import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { toCsv } from '../src/lib/csv.js';
import { CRITICAL, MEDIUM, startApp } from './helpers.js';

let t, admin, analyst, developer, auditor;
beforeAll(async () => {
  t = await startApp();
  [admin, analyst, developer, auditor] = await Promise.all(
    ['admin', 'analyst', 'developer', 'auditor'].map((r) => t.loginAs(r)),
  );
});
afterAll(() => t.stop());

const get = async (agent, id) => (await agent.get(`/api/findings/${id}`).expect(200)).body;
async function move(agent, id, to, extra = {}) {
  const { finding } = await get(admin, id);
  return agent.post(`/api/findings/${id}/transitions`).send({ to, version: finding.version, note: 'Motivo', ...extra });
}
const daysBetween = (from, to) => Math.round((new Date(to) - new Date(from)) / 86_400_000);
const payload = (f, changes) => ({
  title: f.title, description: f.description, remediation: f.remediation, assetId: f.assetId,
  assigneeId: f.assigneeId, cve: f.cve, cwe: f.cwe, cvssVector: f.cvssVector, version: f.version, ...changes,
});

describe('registro', () => {
  it('calcula en el servidor el puntaje, la severidad y el plazo', async () => {
    const f = await t.addFinding(analyst, { cwe: 'CWE-89', cve: '' });
    expect(f).toMatchObject({ cvssScore: 9.8, severity: 'critical', status: 'open', cwe: 'CWE-89', cve: null });
    expect(daysBetween(f.openedAt, f.dueAt)).toBe(7);
  });

  it('no acepta que el cliente imponga el puntaje', async () => {
    const asset = await t.addAsset(analyst);
    await analyst.post('/api/findings')
      .send({ title: 'Título válido', description: 'x', assetId: asset.id, cvssVector: CRITICAL, cvssScore: 0 }).expect(400);
  });

  it.each([
    ['vector', { cvssVector: 'CVSS:3.1/AV:N' }],
    ['CVE', { cve: 'CVE-1' }],
    ['activo inexistente', { assetId: 999_999 }],
  ])('rechaza %s no válido', async (_name, change) => {
    const asset = await t.addAsset(analyst);
    await analyst.post('/api/findings')
      .send({ title: 'Título válido', description: 'x', assetId: asset.id, cvssVector: CRITICAL, ...change }).expect(400);
  });

  it('no se asigna a un auditor', async () => {
    const asset = await t.addAsset(analyst);
    await analyst.post('/api/findings').send({
      title: 'Título válido', description: 'x', assetId: asset.id, cvssVector: CRITICAL, assigneeId: auditor.user.id,
    }).expect(400);
  });
});

describe('control de acceso', () => {
  it('un desarrollador solo alcanza lo que tiene asignado', async () => {
    const own = await t.addFinding(analyst, { assigneeId: developer.user.id });
    const other = await t.addFinding(analyst);
    await get(developer, own.id);
    await developer.get(`/api/findings/${other.id}`).expect(404);
    await developer.post(`/api/findings/${other.id}/comments`).send({ body: 'hola' }).expect(404);
    await developer.post(`/api/findings/${other.id}/transitions`)
      .send({ to: 'in_progress', version: 1 }).expect(404);

    const list = (await developer.get('/api/findings?pageSize=100').expect(200)).body;
    expect(list.items.every((i) => i.assigneeId === developer.user.id)).toBe(true);
    const csv = (await developer.get('/api/findings/export.csv').expect(200)).text;
    expect(csv).toContain(own.code);
    expect(csv).not.toContain(other.code);
    expect((await developer.get('/api/metrics').expect(200)).body.totals.total).toBe(list.total);
  });

  it('un desarrollador no crea, edita ni importa', async () => {
    const f = await t.addFinding(analyst, { assigneeId: developer.user.id });
    await developer.post('/api/findings').send({}).expect(403);
    await developer.put(`/api/findings/${f.id}`).send(payload(f, { cvssVector: MEDIUM })).expect(403);
    await developer.post('/api/findings/import/npm-audit').send({}).expect(403);
  });

  it('auditoría lee todo y no escribe nada', async () => {
    const f = await t.addFinding(analyst);
    await get(auditor, f.id);
    await auditor.post('/api/findings').send({}).expect(403);
    await auditor.post(`/api/findings/${f.id}/comments`).send({ body: 'hola' }).expect(403);
    await auditor.post(`/api/findings/${f.id}/transitions`).send({ to: 'in_progress', version: 1 }).expect(403);
  });
});

describe('ciclo de vida', () => {
  it('va de abierto a cerrado, con la verificación de otra persona', async () => {
    const f = await t.addFinding(analyst, { assigneeId: developer.user.id });
    expect((await move(developer, f.id, 'in_progress')).status).toBe(200);
    expect((await move(developer, f.id, 'fixed')).status).toBe(200);
    expect((await move(developer, f.id, 'closed')).status).toBe(403);
    const closed = await move(analyst, f.id, 'closed');
    expect(closed.body.finding).toMatchObject({ status: 'closed' });
    expect(closed.body.finding.closedAt).not.toBeNull();

    const { events } = await get(analyst, f.id);
    expect(events.map((e) => e.toStatus)).toEqual(['in_progress', 'fixed', 'closed']);
  });

  it('quien corrige no puede verificar su propia corrección', async () => {
    const f = await t.addFinding(analyst);
    await move(analyst, f.id, 'in_progress');
    await move(analyst, f.id, 'fixed');
    expect((await get(analyst, f.id)).transitions.map((x) => x.to)).not.toContain('closed');
    expect((await move(analyst, f.id, 'closed')).body.error.code).toBe('four_eyes');
    expect((await move(admin, f.id, 'closed')).status).toBe(200);
  });

  it('descartar un hallazgo necesita dos personas, y el plazo sigue corriendo', async () => {
    const f = await t.addFinding(analyst);
    await move(analyst, f.id, 'in_progress');
    await move(analyst, f.id, 'fixed');
    await move(analyst, f.id, 'in_progress');
    expect((await move(analyst, f.id, 'dismissal_review')).status).toBe(200);
    expect((await move(analyst, f.id, 'false_positive')).body.error.code).toBe('four_eyes');
    await t.root.execute('UPDATE findings SET due_at = NOW() - INTERVAL 1 DAY WHERE id = ?', [f.id]);
    expect((await get(admin, f.id)).finding.overdue).toBe(true);
    expect((await move(admin, f.id, 'false_positive')).status).toBe(200);
  });

  it('rechaza saltos y cambios sin justificación', async () => {
    const f = await t.addFinding(analyst);
    expect((await move(admin, f.id, 'closed')).status).toBe(409);
    expect((await move(admin, f.id, 'false_positive')).status).toBe(409);
    expect((await move(admin, f.id, 'dismissal_review', { note: ' ' })).status).toBe(400);
  });

  it('solo administración acepta un riesgo, y con fecha límite', async () => {
    const f = await t.addFinding(analyst);
    const soon = new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10);
    expect((await move(analyst, f.id, 'risk_accepted', { acceptedUntil: soon })).status).toBe(403);
    expect((await move(admin, f.id, 'risk_accepted')).status).toBe(400);
    expect((await move(admin, f.id, 'risk_accepted', { acceptedUntil: '2001-01-01' })).status).toBe(400);
    expect((await move(admin, f.id, 'risk_accepted', { acceptedUntil: soon })).body.finding.overdue).toBe(false);

    await t.root.execute('UPDATE findings SET risk_accepted_until = NOW() - INTERVAL 1 DAY WHERE id = ?', [f.id]);
    expect((await get(admin, f.id)).finding.overdue).toBe(true);
  });

  it('al reabrir empieza un plazo nuevo', async () => {
    const f = await t.addFinding(analyst);
    await move(analyst, f.id, 'dismissal_review');
    await move(admin, f.id, 'false_positive');
    await t.root.execute('UPDATE findings SET opened_at = NOW() - INTERVAL 90 DAY, due_at = NOW() - INTERVAL 83 DAY WHERE id = ?', [f.id]);
    const { finding } = (await move(analyst, f.id, 'open')).body;
    expect(daysBetween(new Date(), finding.dueAt)).toBe(7);
  });
});

describe('edición', () => {
  const edit = (agent, f, changes) => agent.put(`/api/findings/${f.id}`).send(payload(f, changes));
  const resolve = (agent, f, approve) =>
    agent.post(`/api/findings/${f.id}/severity`).send({ approve, version: f.version });

  it('subir la severidad rige de inmediato y recalcula el plazo desde la fecha original', async () => {
    const f = await t.addFinding(analyst, { cvssVector: MEDIUM });
    const { finding } = (await edit(analyst, f, { cvssVector: CRITICAL }).expect(200)).body;
    expect(finding).toMatchObject({ severity: 'critical', cvssScore: 9.8, version: 2, proposal: null });
    expect(daysBetween(f.openedAt, finding.dueAt)).toBe(7);
  });

  it('bajarla espera la aprobación de otra persona', async () => {
    const f = await t.addFinding(analyst);
    const proposed = (await edit(analyst, f, { cvssVector: MEDIUM, title: 'Título corregido' }).expect(200)).body.finding;
    expect(proposed).toMatchObject({
      title: 'Título corregido', severity: 'critical', dueAt: f.dueAt,
      proposal: { score: 6.1, severity: 'medium', byId: analyst.user.id },
    });
    expect((await resolve(analyst, proposed, true).expect(403)).body.error.code).toBe('four_eyes');
    await resolve(developer, proposed, true).expect(403);
    await resolve(auditor, proposed, true).expect(403);

    const approved = (await resolve(admin, proposed, true).expect(200)).body.finding;
    expect(approved).toMatchObject({ severity: 'medium', cvssScore: 6.1, proposal: null });
    expect(daysBetween(f.openedAt, approved.dueAt)).toBe(90);
    await resolve(admin, approved, true).expect(409);
  });

  it('la propuesta se puede retirar, y no se pierde al editar otros campos', async () => {
    const f = await t.addFinding(analyst);
    const proposed = (await edit(analyst, f, { cvssVector: MEDIUM })).body.finding;
    const edited = (await edit(admin, proposed, { title: 'Otro título' })).body.finding;
    expect(edited.proposal.byId).toBe(analyst.user.id);
    const withdrawn = (await resolve(analyst, edited, false).expect(200)).body.finding;
    expect(withdrawn).toMatchObject({ severity: 'critical', proposal: null });
  });

  it('no pisa los cambios de otra persona', async () => {
    const f = await t.addFinding(analyst);
    const results = await Promise.all([
      edit(analyst, f, { title: 'Versión de análisis' }), edit(admin, f, { title: 'Versión de administración' }),
    ]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 409]);
  });
});

describe('listado y exportación', () => {
  it('filtra, ordena y trata los comodines como texto', async () => {
    const asset = await t.addAsset(analyst);
    const mild = await t.addFinding(analyst, { assetId: asset.id, title: 'Oferta 100% falsa', cvssVector: MEDIUM });
    const severe = await t.addFinding(analyst, { assetId: asset.id, title: 'Otra cosa' });
    const list = async (qs) =>
      (await analyst.get(`/api/findings?assetId=${asset.id}&${qs}`).expect(200)).body.items.map((i) => i.id);
    expect(await list('sort=score')).toEqual([severe.id, mild.id]);
    expect(await list('severity=medium')).toEqual([mild.id]);
    expect(await list('search=100%25')).toEqual([mild.id]);
    expect(await list('search=%25')).toEqual([mild.id]);
    expect(await list(`search=${severe.code}`)).toEqual([severe.id]);
    expect(await list('overdue=true')).toEqual([]);
    expect(await list('page=2&pageSize=1&sort=score')).toEqual([mild.id]);
  });

  it('al ordenar por plazo deja lo cerrado al final', async () => {
    const asset = await t.addAsset(analyst);
    const done = await t.addFinding(analyst, { assetId: asset.id });
    const pending = await t.addFinding(analyst, { assetId: asset.id, cvssVector: MEDIUM });
    await move(analyst, done.id, 'dismissal_review');
    await move(admin, done.id, 'false_positive');
    const { items } = (await analyst.get(`/api/findings?assetId=${asset.id}`).expect(200)).body;
    expect(items.map((i) => i.id)).toEqual([pending.id, done.id]);
  });

  it.each(['sort=id;DROP TABLE users', 'pageSize=1000', 'otro=1', 'search=a&search=b'])(
    'rechaza el parámetro %s', (qs) => analyst.get(`/api/findings?${qs}`).expect(400));

  it('no exporta fórmulas ejecutables', async () => {
    await t.addFinding(analyst, { title: '=HYPERLINK("http://x")' });
    const { text } = await analyst.get('/api/findings/export.csv').expect(200);
    expect(text).toContain(`"'=HYPERLINK(""http://x"")"`);
  });
});

describe('fórmulas en el CSV', () => {
  it.each([
    ['=1+1', "'=1+1"],
    ['Hallazgo;=1+41;x', "Hallazgo;'=1+41;x"],
    ['a, @SUM(1)', "a, '@SUM(1)"],
    ['a;"=1+1"', `a;""'=1+1""`],
    ['a\t-1', "a\t'-1"],
    ['Falla en a=b; ver CWE-79', 'Falla en a=b; ver CWE-79'],
  ])('%j', (value, expected) => {
    expect(toCsv([['v', 'V']], [{ v: value }]).split('\r\n')[1]).toBe(`"${expected}"`);
  });
});

describe('importación de npm audit', () => {
  const advisory = (n, vectorString = CRITICAL) => ({
    source: n, name: 'paquete', title: `Aviso ${n}`, url: `https://github.com/advisories/GHSA-aaaa-bbbb-000${n}`,
    severity: 'high', cwe: ['CWE-1321'], cvss: { score: 9.8, vectorString }, range: '<1.0.0',
  });
  const report = {
    auditReportVersion: 2,
    vulnerabilities: {
      paquete: { name: 'paquete', via: [advisory(1), advisory(2, null)] },
      // Afectado de rebote: apunta al mismo aviso y no debe duplicarlo.
      dependiente: { name: 'dependiente', via: ['paquete', advisory(1)] },
    },
    metadata: {},
  };

  it('crea una sola vez cada aviso e informa los que aparta', async () => {
    const asset = await t.addAsset(analyst);
    const send = () => analyst.post('/api/findings/import/npm-audit').send({ assetId: asset.id, report }).expect(200);
    expect((await send()).body).toMatchObject({ created: 1, duplicated: 0, skipped: [{ title: 'Aviso 2' }] });
    expect((await send()).body).toMatchObject({ created: 0, duplicated: 1 });
    const { items } = (await analyst.get(`/api/findings?assetId=${asset.id}`)).body;
    expect(items[0]).toMatchObject({ title: 'paquete: Aviso 1', severity: 'critical', cwe: 'CWE-1321' });
  });

  it('acepta reportes de más de 100 kB, y solo en esa ruta', async () => {
    const asset = await t.addAsset(analyst);
    const big = { ...report, metadata: { filler: 'x'.repeat(200_000) } };
    await analyst.post('/api/findings/import/npm-audit').send({ assetId: asset.id, report: big }).expect(200);
    await analyst.post('/api/findings').send({ description: 'x'.repeat(200_000) }).expect(413);
  });
});

describe('plazos y métricas', () => {
  it('solo administración cambia los plazos, y deben ser coherentes', async () => {
    const sla = { critical: 5, high: 20, medium: 60, low: 120 };
    await analyst.put('/api/sla').send(sla).expect(403);
    await admin.put('/api/sla').send({ ...sla, critical: 30 }).expect(400);
    await admin.put('/api/sla').send(sla).expect(200);
    const f = await t.addFinding(analyst);
    expect(daysBetween(f.openedAt, f.dueAt)).toBe(5);
  });

  it('cuenta los vencidos y la tendencia semanal', async () => {
    const before = (await admin.get('/api/metrics').expect(200)).body;
    const f = await t.addFinding(analyst);
    await t.root.execute('UPDATE findings SET due_at = NOW() - INTERVAL 1 DAY WHERE id = ?', [f.id]);
    const after = (await admin.get('/api/metrics').expect(200)).body;
    expect(after.totals.overdue).toBe(before.totals.overdue + 1);
    expect(after.trend).toHaveLength(12);
    expect(after.trend.at(-1).opened).toBe(before.trend.at(-1).opened + 1);
    expect(after.averageDaysToClose).toEqual(expect.any(Number));
  });
});
