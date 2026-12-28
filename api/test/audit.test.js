import { afterEach, beforeEach, expect, it } from 'vitest';
import { startApp } from './helpers.js';

let t;
let admin;
beforeEach(async () => {
  t = await startApp();
  admin = await t.loginAs('admin');
  await t.addFinding(admin);
});
afterEach(() => t.stop());

const verify = async () => (await admin.get('/api/audit/verify').expect(200)).body;

it('registra quién hizo qué y la cadena queda íntegra', async () => {
  const { body } = await admin.get('/api/audit').expect(200);
  expect(body.items.map((i) => i.action)).toEqual(['finding.created', 'asset.created', 'auth.login']);
  expect(body.items[0].actorName).toBe(admin.user.name);
  expect(await verify()).toMatchObject({ valid: true, checked: 3 });
});

it('mantiene la cadena con escrituras simultáneas', async () => {
  await Promise.all(Array.from({ length: 20 }, () => t.addAsset(admin)));
  expect(await verify()).toMatchObject({ valid: true, checked: 23 });
});

it.each([
  ['editar un registro', "UPDATE audit_log SET details = '{}' WHERE id = 2", 2],
  ['cambiar al autor', 'UPDATE audit_log SET actor_id = NULL WHERE id = 3', 3],
  ['borrar uno intermedio', 'DELETE FROM audit_log WHERE id = 2', 2],
  ['borrar el último', 'DELETE FROM audit_log WHERE id = 3', 3],
])('detecta %s', async (_name, sql, brokenAt) => {
  await t.root.query(sql);
  expect(await verify()).toMatchObject({ valid: false, brokenAt });
});

it('detecta un recorte que también ajusta la cabecera', async () => {
  await t.root.query('DELETE FROM audit_log WHERE id = 3');
  await t.root.query('UPDATE audit_head SET last_id = 2, last_hash = (SELECT hash FROM audit_log WHERE id = 2)');
  expect(await verify()).toMatchObject({ valid: false, reason: 'head' });
});

it('la cuenta de la aplicación no puede alterar la auditoría ni el esquema', async () => {
  const denied = { code: 'ER_TABLEACCESS_DENIED_ERROR' };
  await expect(t.db.run("UPDATE audit_log SET details = '{}'")).rejects.toMatchObject(denied);
  await expect(t.db.run('DELETE FROM audit_log')).rejects.toMatchObject(denied);
  await expect(t.db.run('DROP TABLE users')).rejects.toMatchObject(denied);
});

it('solo la leen administración y auditoría', async () => {
  for (const [role, status] of [['auditor', 200], ['analyst', 403], ['developer', 403]]) {
    const agent = await t.loginAs(role);
    await agent.get('/api/audit').expect(status);
    await agent.get('/api/audit/verify').expect(status);
  }
});
