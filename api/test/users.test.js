import { afterAll, beforeAll, expect, it } from 'vitest';
import { startApp } from './helpers.js';

let t;
let admin;
beforeAll(async () => {
  t = await startApp();
  admin = await t.loginAs('admin');
});
afterAll(() => t.stop());

it.each(['analyst', 'developer', 'auditor'])('%s no administra cuentas', async (role) => {
  const agent = await t.loginAs(role);
  await agent.get('/api/users').expect(403);
  await agent.post('/api/users').send({ email: 'x@ejemplo.cl', name: 'Equis', role: 'admin' }).expect(403);
  await agent.patch(`/api/users/${agent.user.id}`).send({ role: 'admin' }).expect(403);
  await agent.post(`/api/users/${admin.user.id}/reset-password`).expect(403);
});

it('crea una cuenta con contraseña temporal', async () => {
  const res = await admin.post('/api/users')
    .send({ email: 'Nueva@Ejemplo.cl', name: 'Persona Nueva', role: 'developer' }).expect(201);
  expect(res.body.user).toMatchObject({ email: 'nueva@ejemplo.cl', mustChangePassword: true });

  const agent = t.client();
  const login = await agent.post('/api/auth/login')
    .send({ email: 'nueva@ejemplo.cl', password: res.body.temporaryPassword }).expect(200);
  expect(login.body.user.mustChangePassword).toBe(true);
  await admin.post('/api/users')
    .send({ email: 'nueva@ejemplo.cl', name: 'Otra', role: 'developer' }).expect(409);
});

it('rechaza campos que no corresponden', () =>
  admin.post('/api/users')
    .send({ email: 'z@ejemplo.cl', name: 'Zeta', role: 'developer', password_hash: 'x' }).expect(400));

it('al desactivar o reiniciar la contraseña corta las sesiones', async () => {
  const one = await t.loginAs('analyst');
  await admin.patch(`/api/users/${one.user.id}`).send({ active: false }).expect(200);
  await one.get('/api/auth/me').expect(401);

  const two = await t.loginAs('analyst');
  await admin.post(`/api/users/${two.user.id}/reset-password`).expect(200);
  await two.get('/api/auth/me').expect(401);
});

it('un cambio de rol rige de inmediato', async () => {
  const agent = await t.loginAs('analyst');
  await admin.patch(`/api/users/${agent.user.id}`).send({ role: 'developer' }).expect(200);
  await agent.get('/api/assets').expect(403);
});

it('siempre queda un administrador, aunque dos se quiten el rol a la vez', async () => {
  const other = await t.loginAs('admin');
  const demote = (agent) => agent.patch(`/api/users/${agent.user.id}`).send({ role: 'analyst' });
  const statuses = (await Promise.all([demote(admin), demote(other)])).map((r) => r.status).sort();
  expect(statuses).toEqual([200, 409]);
});
