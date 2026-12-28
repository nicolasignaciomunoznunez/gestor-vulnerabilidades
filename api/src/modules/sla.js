import { Router } from 'express';
import { z } from 'zod';
import { requireRole } from '../middleware/auth.js';
import { validate } from '../middleware/validate.js';

const days = z.number().int().min(1).max(365);
const body = z
  .strictObject({ critical: days, high: days, medium: days, low: days })
  .refine((v) => v.critical <= v.high && v.high <= v.medium && v.medium <= v.low, {
    message: 'Una severidad mayor no puede tener un plazo más largo',
  });

export async function readSla(db) {
  const rows = await db.all('SELECT severity, days FROM sla_policies');
  return Object.fromEntries(rows.map((r) => [r.severity, r.days]));
}

/** Un hallazgo sin severidad (CVSS 0) no tiene plazo. */
export const dueDate = (sla, severity, from) =>
  sla[severity] ? new Date(from.getTime() + sla[severity] * 86_400_000) : null;

export function slaRouter({ db, audit }) {
  const router = Router();

  router.get('/', async (_req, res) => res.json({ sla: await readSla(db) }));

  // Rige para hallazgos nuevos o reabiertos: cambiar plazos ya comprometidos falsearía las métricas.
  router.put('/', requireRole('admin'), validate({ body }), async (req, res) => {
    await db.transaction(async (tx) => {
      for (const [severity, value] of Object.entries(req.valid.body)) {
        await tx.run('UPDATE sla_policies SET days = ? WHERE severity = ?', [value, severity]);
      }
      await audit.record(tx, {
        actorId: req.user.id, action: 'sla.updated', entity: 'sla', details: req.valid.body, ip: req.ip,
      });
    });
    res.json({ sla: req.valid.body });
  });

  return router;
}
