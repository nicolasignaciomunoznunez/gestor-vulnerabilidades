import { calculate, CvssError } from '@gv/cvss';
import { Router, json } from 'express';
import { z } from 'zod';
import { toCsv } from '../lib/csv.js';
import { badRequest, conflict, forbidden, notFound } from '../lib/errors.js';
import { npmAuditSchema, parseNpmAudit } from '../lib/npm-audit.js';
import { assertTransition, availableTransitions, EDITABLE, IN_REVIEW, STATUSES } from '../lib/workflow.js';
import { requireRole } from '../middleware/auth.js';
import { idParams, limitParams, pagination, validate } from '../middleware/validate.js';
import { dueDate, readSla } from './sla.js';

const id = z.number().int().positive();
const emptyToNull = (schema) => z.preprocess((v) => (v === '' ? null : v), schema.nullable().default(null));

const cvssVector = z.string().max(60).transform((value, ctx) => {
  try {
    return calculate(value);
  } catch (error) {
    if (!(error instanceof CvssError)) throw error;
    ctx.addIssue({ code: 'custom', message: error.message });
    return z.NEVER;
  }
});

const findingFields = {
  title: z.string().trim().min(5).max(200),
  description: z.string().trim().min(1).max(10_000),
  remediation: z.string().trim().max(10_000).default(''),
  assetId: id,
  assigneeId: id.nullable().default(null),
  cve: emptyToNull(z.string().regex(/^CVE-\d{4}-\d{4,10}$/, 'Usa el formato CVE-2024-12345')),
  cwe: emptyToNull(z.string().regex(/^CWE-\d{1,5}$/, 'Usa el formato CWE-79')),
  cvssVector,
};
const createBody = z.strictObject(findingFields);
const version = z.number().int().positive();
const updateBody = z.strictObject({ ...findingFields, version });
const note = z.string().trim().max(5_000);
const transitionBody = z.strictObject({
  to: z.enum(STATUSES),
  note: note.default(''),
  acceptedUntil: z.iso.date().transform((v) => new Date(`${v}T23:59:59Z`)).optional(),
  version,
});
const severityBody = z.strictObject({ approve: z.boolean(), version });
const commentBody = z.strictObject({ body: note.min(1) });
const importBody = z.strictObject({ assetId: id, report: npmAuditSchema });

const filters = {
  status: z.enum([...STATUSES, 'active', 'review']).optional(),
  severity: z.enum(['none', 'low', 'medium', 'high', 'critical']).optional(),
  assetId: z.coerce.number().int().positive().optional(),
  mine: z.literal('true').optional(),
  overdue: z.literal('true').optional(),
  search: z.string().trim().max(100).optional(),
};
const SORTS = {
  // Lo que ya no tiene un plazo corriendo va al final.
  due: "f.status NOT IN ('open', 'in_progress', 'dismissal_review'), f.due_at IS NULL, f.due_at, f.id",
  score: 'f.cvss_score DESC, f.id',
  recent: 'f.id DESC',
};
const listQuery = z.strictObject({
  ...pagination,
  ...filters,
  sort: z.enum(Object.keys(SORTS)).default('due'),
});
const exportQuery = z.strictObject(filters);

/** Todo lo que falta por cerrar, incluido lo que espera revisión. */
export const ACTIVE = "f.status IN ('open', 'in_progress', 'fixed', 'dismissal_review')";

/** Vencido: pasó el plazo sin corregir, o caducó la aceptación del riesgo. */
export const OVERDUE = `COALESCE(
  (f.status IN ('open', 'in_progress', 'dismissal_review') AND f.due_at < UTC_TIMESTAMP(3))
  OR (f.status = 'risk_accepted' AND f.risk_accepted_until < UTC_TIMESTAMP(3)), 0)`;

/**
 * Filtro de acceso que toda consulta de hallazgos debe incluir. Un desarrollador solo ve lo que
 * tiene asignado; pedir otro hallazgo responde 404 para no revelar que existe.
 */
export function visibility(user) {
  return user.role === 'developer'
    ? { sql: 'f.assignee_id = ?', params: [user.id] }
    : { sql: 'TRUE', params: [] };
}

const SELECT = `SELECT f.id, f.title, f.description, f.remediation, f.cve, f.cwe,
    f.cvss_vector AS cvssVector, f.cvss_score AS cvssScore, f.severity, f.status,
    f.asset_id AS assetId, a.name AS assetName, a.environment AS assetEnvironment,
    f.assignee_id AS assigneeId, u.name AS assigneeName, c.name AS createdByName,
    f.submitted_by AS submittedBy, f.proposed_vector AS proposedVector, f.proposed_by AS proposedBy,
    p.name AS proposedByName, f.created_at AS createdAt, f.opened_at AS openedAt, f.due_at AS dueAt,
    f.risk_accepted_until AS riskAcceptedUntil, f.closed_at AS closedAt, f.version,
    ${OVERDUE} AS overdue
  FROM findings f
  JOIN assets a ON a.id = f.asset_id
  JOIN users c ON c.id = f.created_by
  LEFT JOIN users u ON u.id = f.assignee_id
  LEFT JOIN users p ON p.id = f.proposed_by`;

const code = (findingId) => `VUL-${String(findingId).padStart(4, '0')}`;
const toFinding = ({ proposedVector, proposedBy, proposedByName, ...row }) => ({
  ...row,
  code: code(row.id),
  overdue: Boolean(row.overdue),
  proposal: proposedVector && {
    ...pick(calculate(proposedVector), ['vector', 'score', 'severity']),
    byId: proposedBy,
    byName: proposedByName,
  },
});
const pick = (object, keys) => Object.fromEntries(keys.map((k) => [k, object[k]]));

export function findingsRouter({ db, audit }) {
  const router = Router();
  const canWrite = requireRole('admin', 'analyst');
  const canParticipate = requireRole('admin', 'analyst', 'developer');

  async function load(executor, findingId, user, lock = '') {
    const scope = visibility(user);
    const row = await executor.one(`${SELECT} WHERE f.id = ? AND ${scope.sql} ${lock}`, [
      findingId,
      ...scope.params,
    ]);
    if (!row) throw notFound('El hallazgo no existe');
    return toFinding(row);
  }

  /** Bloquea la fila y comprueba que nadie la haya cambiado desde que el usuario la abrió. */
  async function loadForUpdate(tx, findingId, user, expectedVersion) {
    const finding = await load(tx, findingId, user, 'FOR UPDATE OF f');
    if (finding.version !== expectedVersion) {
      throw conflict('Otra persona modificó este hallazgo. Recarga para ver los cambios.', 'stale_version');
    }
    return finding;
  }

  async function addEvent(tx, findingId, authorId, kind, body, from = null, to = null) {
    await tx.run(
      `INSERT INTO finding_events (finding_id, author_id, kind, body, from_status, to_status)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [findingId, authorId, kind, body, from, to],
    );
  }

  async function assertReferences(tx, { assetId, assigneeId }, previousAssignee = null) {
    if (!(await tx.one('SELECT id FROM assets WHERE id = ?', [assetId]))) {
      throw badRequest('El activo no existe');
    }
    if (assigneeId && assigneeId !== previousAssignee) {
      const assignee = await tx.one(
        "SELECT id FROM users WHERE id = ? AND active AND role <> 'auditor'",
        [assigneeId],
      );
      if (!assignee) throw badRequest('No se puede asignar a esa persona');
    }
  }

  router.get('/', validate({ query: listQuery }), async (req, res) => {
    const { sort, ...query } = req.valid.query;
    const { where, params } = buildFilter(query, req.user);
    const [{ total }, rows] = await Promise.all([
      db.one(`SELECT COUNT(*) AS total FROM findings f WHERE ${where}`, params),
      db.all(`${SELECT} WHERE ${where} ORDER BY ${SORTS[sort]} LIMIT ? OFFSET ?`, [
        ...params,
        ...limitParams(query),
      ]),
    ]);
    res.json({ total, items: rows.map(toFinding) });
  });

  router.get('/export.csv', validate({ query: exportQuery }), async (req, res) => {
    const { where, params } = buildFilter(req.valid.query, req.user);
    const rows = await db.all(`${SELECT} WHERE ${where} ORDER BY f.id LIMIT 10000`, params);
    await db.transaction((tx) =>
      audit.record(tx, {
        actorId: req.user.id, action: 'finding.exported', entity: 'finding',
        details: { rows: rows.length }, ip: req.ip,
      }),
    );
    res.type('text/csv').attachment('hallazgos.csv').send(toCsv(CSV_COLUMNS, rows.map(toFinding)));
  });

  router.post('/', canWrite, validate({ body: createBody }), async (req, res) => {
    const input = req.valid.body;
    const finding = await db.transaction(async (tx) => {
      await assertReferences(tx, input);
      const findingId = await insert(tx, input, await readSla(tx), req.user.id);
      await audit.record(tx, {
        actorId: req.user.id, action: 'finding.created', entity: 'finding', entityId: findingId,
        details: { severity: input.cvssVector.severity, assetId: input.assetId }, ip: req.ip,
      });
      return load(tx, findingId, req.user);
    });
    res.status(201).json({ finding });
  });

  // Los reportes de dependencias superan el límite general de 100 kB. Se lee después de autorizar.
  router.post(
    '/import/npm-audit',
    canWrite,
    json({ limit: '2mb' }),
    validate({ body: importBody }),
    async (req, res) => {
      const { assetId, report } = req.valid.body;
      const { findings, skipped } = parseNpmAudit(report);
      const summary = await db.transaction(async (tx) => {
        // Bloquear el activo ordena dos importaciones simultáneas del mismo reporte.
        if (!(await tx.one('SELECT id FROM assets WHERE id = ? FOR UPDATE', [assetId]))) {
          throw badRequest('El activo no existe');
        }
        const known = new Set(
          (await tx.all('SELECT external_ref AS ref FROM findings WHERE asset_id = ? AND external_ref IS NOT NULL', [assetId]))
            .map((r) => r.ref),
        );
        const fresh = findings.filter((f) => !known.has(f.externalRef));
        const sla = await readSla(tx);
        for (const f of fresh) {
          await insert(tx, { ...f, cvssVector: f.cvss, assetId, assigneeId: null, cve: null }, sla, req.user.id);
        }
        const result = { created: fresh.length, duplicated: findings.length - fresh.length, skipped };
        await audit.record(tx, {
          actorId: req.user.id, action: 'finding.imported', entity: 'asset', entityId: assetId,
          details: { source: 'npm-audit', ...result, skipped: skipped.length }, ip: req.ip,
        });
        return result;
      });
      res.json(summary);
    },
  );

  router.get('/:id', validate({ params: idParams }), async (req, res) => {
    const finding = await load(db, req.valid.params.id, req.user);
    const events = await db.all(
      `SELECT e.id, e.kind, e.body, e.from_status AS fromStatus, e.to_status AS toStatus,
              e.created_at AS createdAt, u.name AS authorName
         FROM finding_events e JOIN users u ON u.id = e.author_id
        WHERE e.finding_id = ? ORDER BY e.id`,
      [finding.id],
    );
    res.json({ finding, events, transitions: availableTransitions(finding, req.user) });
  });

  router.put('/:id', canWrite, validate({ params: idParams, body: updateBody }), async (req, res) => {
    const input = req.valid.body;
    const finding = await db.transaction(async (tx) => {
      const before = await loadForUpdate(tx, req.valid.params.id, req.user, input.version);
      if (!EDITABLE.includes(before.status)) {
        throw conflict('Solo se editan hallazgos abiertos o en curso', 'not_editable');
      }
      await assertReferences(tx, input, before.assigneeId);

      // Bajar el puntaje alarga el plazo o lo elimina: queda propuesto hasta que otra persona lo
      // apruebe. Subirlo rige de inmediato, y descarta una baja pendiente.
      const lowers = input.cvssVector.score < before.cvssScore;
      const cvss = lowers ? calculate(before.cvssVector) : input.cvssVector;
      const keepsProposal = !lowers && cvss.vector === before.cvssVector;
      const [proposedVector, proposedBy] =
        lowers ? [input.cvssVector.vector, req.user.id]
        : keepsProposal ? [before.proposal?.vector ?? null, before.proposal?.byId ?? null]
        : [null, null];
      const dueAt = await dueAfter(tx, before, cvss.severity);
      await tx.run(
        `UPDATE findings SET title = ?, description = ?, remediation = ?, asset_id = ?, assignee_id = ?,
                cve = ?, cwe = ?, cvss_vector = ?, cvss_score = ?, severity = ?, due_at = ?,
                proposed_vector = ?, proposed_by = ?, version = version + 1
          WHERE id = ?`,
        [
          input.title, input.description, input.remediation, input.assetId, input.assigneeId,
          input.cve, input.cwe, cvss.vector, cvss.score, cvss.severity, dueAt,
          proposedVector, proposedBy, before.id,
        ],
      );
      if (lowers) {
        await addEvent(tx, before.id, req.user.id, 'severity',
          `Propuso bajar el puntaje de ${before.cvssScore} a ${input.cvssVector.score}`);
      }
      const after = await load(tx, before.id, req.user);
      await audit.record(tx, {
        actorId: req.user.id, action: 'finding.updated', entity: 'finding', entityId: before.id,
        details: diff(before, after), ip: req.ip,
      });
      return after;
    });
    res.json({ finding });
  });

  router.post(
    '/:id/severity',
    canWrite,
    validate({ params: idParams, body: severityBody }),
    async (req, res) => {
      const { approve, version: expected } = req.valid.body;
      const finding = await db.transaction(async (tx) => {
        const before = await loadForUpdate(tx, req.valid.params.id, req.user, expected);
        const { proposal } = before;
        if (!proposal || !EDITABLE.includes(before.status)) {
          throw conflict('No hay un cambio de severidad por aprobar', 'no_proposal');
        }
        // Rechazar sí está permitido a quien propuso: es retirar su propuesta.
        if (approve && proposal.byId === req.user.id) {
          throw forbidden('Quien propuso bajar la severidad no puede aprobarla', 'four_eyes');
        }
        const next = approve ? calculate(proposal.vector) : calculate(before.cvssVector);
        await tx.run(
          `UPDATE findings SET cvss_vector = ?, cvss_score = ?, severity = ?, due_at = ?,
                  proposed_vector = NULL, proposed_by = NULL, version = version + 1
            WHERE id = ?`,
          [next.vector, next.score, next.severity, await dueAfter(tx, before, next.severity), before.id],
        );
        await addEvent(tx, before.id, req.user.id, 'severity',
          approve ? `Aprobó bajar el puntaje de ${before.cvssScore} a ${next.score}`
          : `Descartó bajar el puntaje a ${proposal.score}`);
        await audit.record(tx, {
          actorId: req.user.id, action: approve ? 'finding.severity_approved' : 'finding.severity_rejected',
          entity: 'finding', entityId: before.id,
          details: { from: before.cvssVector, to: proposal.vector, proposedBy: proposal.byId }, ip: req.ip,
        });
        return load(tx, before.id, req.user);
      });
      res.json({ finding });
    },
  );

  router.post(
    '/:id/transitions',
    canParticipate,
    validate({ params: idParams, body: transitionBody }),
    async (req, res) => {
      const { to, note: text, acceptedUntil, version: expected } = req.valid.body;
      const finding = await db.transaction(async (tx) => {
        const before = await loadForUpdate(tx, req.valid.params.id, req.user, expected);
        assertTransition(before, to, req.user, { note: text, acceptedUntil });

        const now = new Date();
        const reopened = to === 'open';
        await tx.run(
          `UPDATE findings SET status = ?, submitted_by = ?, closed_at = ?, risk_accepted_until = ?,
                  opened_at = ?, due_at = ?,
                  proposed_vector = IF(?, proposed_vector, NULL), proposed_by = IF(?, proposed_by, NULL),
                  version = version + 1
            WHERE id = ?`,
          [
            to,
            IN_REVIEW.includes(to) ? req.user.id
              : ['closed', 'false_positive'].includes(to) ? before.submittedBy : null,
            to === 'closed' ? now : null,
            to === 'risk_accepted' ? acceptedUntil : null,
            reopened ? now : before.openedAt,
            reopened ? dueDate(await readSla(tx), before.severity, now) : before.dueAt,
            // Una baja de severidad pendiente solo tiene sentido mientras se pueda editar.
            EDITABLE.includes(to), EDITABLE.includes(to),
            before.id,
          ],
        );
        await addEvent(tx, before.id, req.user.id, 'status', text, before.status, to);
        await audit.record(tx, {
          actorId: req.user.id, action: 'finding.status_changed', entity: 'finding', entityId: before.id,
          details: { from: before.status, to }, ip: req.ip,
        });
        return load(tx, before.id, req.user);
      });
      res.json({ finding });
    },
  );

  router.post(
    '/:id/comments',
    canParticipate,
    validate({ params: idParams, body: commentBody }),
    async (req, res) => {
      await db.transaction(async (tx) => {
        const finding = await load(tx, req.valid.params.id, req.user);
        await addEvent(tx, finding.id, req.user.id, 'comment', req.valid.body.body);
        await audit.record(tx, {
          actorId: req.user.id, action: 'finding.commented', entity: 'finding', entityId: finding.id, ip: req.ip,
        });
      });
      res.status(201).json({ ok: true });
    },
  );

  return router;
}

/** El plazo solo se recalcula si cambia la severidad, y desde la fecha original. */
const dueAfter = async (tx, finding, severity) =>
  severity === finding.severity ? finding.dueAt : dueDate(await readSla(tx), severity, finding.openedAt);

async function insert(tx, input, sla, userId) {
  const now = new Date();
  const cvss = input.cvssVector;
  const { insertId } = await tx.run(
    `INSERT INTO findings (asset_id, title, description, remediation, cve, cwe, external_ref, cvss_vector,
            cvss_score, severity, assignee_id, created_by, created_at, opened_at, due_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      input.assetId, input.title, input.description, input.remediation, input.cve, input.cwe,
      input.externalRef ?? null, cvss.vector, cvss.score, cvss.severity, input.assigneeId, userId,
      now, now, dueDate(sla, cvss.severity, now),
    ],
  );
  return insertId;
}

function buildFilter(query, user) {
  const scope = visibility(user);
  const conditions = [scope.sql];
  const params = [...scope.params];
  const add = (sql, ...values) => {
    conditions.push(sql);
    params.push(...values);
  };
  if (query.status === 'active') add(ACTIVE);
  else if (query.status === 'review') add("f.status IN ('fixed', 'dismissal_review')");
  else if (query.status) add('f.status = ?', query.status);
  if (query.severity) add('f.severity = ?', query.severity);
  if (query.assetId) add('f.asset_id = ?', query.assetId);
  if (query.mine) add('f.assignee_id = ?', user.id);
  if (query.overdue) add(OVERDUE);
  if (query.search) {
    // Sin escapar, % y _ actuarían como comodines.
    const like = `%${query.search.replace(/[\\%_]/g, '\\$&')}%`;
    const byCode = query.search.match(/^VUL-0*(\d{1,15})$/i);
    add('(f.title LIKE ? OR f.cve LIKE ? OR f.cwe LIKE ? OR f.id = ?)', like, like, like, byCode ? Number(byCode[1]) : 0);
  }
  return { where: conditions.map((c) => `(${c})`).join(' AND '), params };
}

const AUDITED = ['title', 'assetId', 'assigneeId', 'cve', 'cwe', 'cvssVector', 'description', 'remediation'];

/** Qué cambió. De los textos largos se anota solo que cambiaron, para no copiarlos a la auditoría. */
function diff(before, after) {
  const changes = {};
  if (after.proposal && after.proposal.vector !== before.proposal?.vector) changes.proposedVector = after.proposal.vector;
  for (const key of AUDITED) {
    if (before[key] === after[key]) continue;
    changes[key] = ['description', 'remediation'].includes(key) ? true : { from: before[key], to: after[key] };
  }
  return changes;
}

const CSV_COLUMNS = [
  ['code', 'Código'], ['title', 'Título'], ['severity', 'Severidad'], ['cvssScore', 'CVSS'],
  ['cvssVector', 'Vector'], ['status', 'Estado'], ['assetName', 'Activo'], ['assetEnvironment', 'Ambiente'],
  ['assigneeName', 'Responsable'], ['cve', 'CVE'], ['cwe', 'CWE'], ['createdAt', 'Creado'],
  ['dueAt', 'Vence'], ['closedAt', 'Cerrado'],
];
