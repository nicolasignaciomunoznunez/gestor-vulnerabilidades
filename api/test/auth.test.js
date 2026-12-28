import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ORIGIN, PASSWORD, startApp } from './helpers.js';

let t;
beforeAll(async () => { t = await startApp(); });
afterAll(() => t.stop());

const login = (email, password = PASSWORD) =>
  t.client().post('/api/auth/login').send({ email, password });

describe('inicio de sesión', () => {
  it('entrega una cookie que JavaScript no puede leer y guarda solo su hash', async () => {
    const user = await t.addUser('analyst');
    const res = await login(user.email).expect(200);
    const cookie = res.headers['set-cookie'][0];
    expect(cookie).toMatch(/HttpOnly/);
    expect(cookie).toMatch(/SameSite=Strict/);
    expect(JSON.stringify(res.body)).not.toMatch(/hash|argon2/i);

    const token = cookie.match(/^sid=([^;]+)/)[1];
    const [rows] = await t.root.execute('SELECT token_hash FROM sessions WHERE user_id = ?', [user.id]);
    expect(rows).toHaveLength(1);
    expect(rows[0].token_hash.toString('base64url')).not.toBe(token);
  });

  it('responde igual con contraseña errada y con cuenta inexistente', async () => {
    const user = await t.addUser('analyst');
    const wrong = await login(user.email, 'otra-clave').expect(401);
    const missing = await login('nadie@ejemplo.cl').expect(401);
    expect(wrong.body).toEqual(missing.body);
  });

  it('bloquea la cuenta tras cinco fallos, aunque después llegue la clave correcta', async () => {
    const user = await t.addUser('analyst');
    for (let i = 0; i < 5; i += 1) await login(user.email, 'otra-clave').expect(401);
    await login(user.email).expect(401);

    await t.root.execute('UPDATE users SET locked_until = NOW() - INTERVAL 1 DAY WHERE id = ?', [user.id]);
    await login(user.email).expect(200);
  });

  it('no deja entrar a una cuenta desactivada', async () => {
    const user = await t.addUser('analyst');
    await t.root.execute('UPDATE users SET active = 0 WHERE id = ?', [user.id]);
    await login(user.email).expect(401);
  });

  it('limita los intentos por dirección IP', async () => {
    const strict = await startApp({ LOGIN_RATE_LIMIT: '2' });
    try {
      const attempt = () => strict.client().post('/api/auth/login').send({ email: 'a@b.cl', password: 'x' });
      await attempt().expect(401);
      await attempt().expect(401);
      await attempt().expect(429);
    } finally {
      await strict.stop();
    }
  });
});

describe('sesión', () => {
  it('deja de servir al cerrarla, incluso si alguien copió la cookie', async () => {
    const user = await t.addUser('analyst');
    const cookie = (await login(user.email)).headers['set-cookie'][0].split(';')[0];
    const me = () => request(t.app).get('/api/auth/me').set('Cookie', cookie);
    await me().expect(200);
    await request(t.app).post('/api/auth/logout').set('Origin', ORIGIN).set('Cookie', cookie).expect(204);
    await me().expect(401);
  });

  it.each([
    ['vence', 'expires_at = NOW() - INTERVAL 1 MINUTE'],
    ['pasa una hora sin uso', 'last_seen_at = NOW() - INTERVAL 61 MINUTE'],
  ])('termina cuando %s', async (_name, change) => {
    const agent = await t.loginAs('analyst');
    await t.root.query(`UPDATE sessions SET ${change} WHERE user_id = ${agent.user.id}`);
    await agent.get('/api/auth/me').expect(401);
  });

  it('usa el prefijo __Host- y Secure con HTTPS', async () => {
    const secure = await startApp({ COOKIE_SECURE: 'true' });
    try {
      const user = await secure.addUser('analyst');
      const res = await secure.client().post('/api/auth/login').send({ email: user.email, password: PASSWORD });
      expect(res.headers['set-cookie'][0]).toMatch(/^__Host-sid=.*; Secure/);
    } finally {
      await secure.stop();
    }
  });
});

describe('contraseñas', () => {
  it('con una temporal solo permite cambiarla', async () => {
    const agent = await t.loginAs('admin', { mustChangePassword: true });
    const blocked = await agent.get('/api/users').expect(403);
    expect(blocked.body.error.code).toBe('password_change_required');
    await agent.post('/api/auth/password')
      .send({ currentPassword: PASSWORD, newPassword: 'mi-clave-definitiva' }).expect(200);
    await agent.get('/api/users').expect(200);
  });

  it('al cambiarla cierra las demás sesiones', async () => {
    const agent = await t.loginAs('analyst');
    const other = t.client();
    await other.post('/api/auth/login').send({ email: agent.user.email, password: PASSWORD }).expect(200);
    await agent.post('/api/auth/password')
      .send({ currentPassword: PASSWORD, newPassword: 'mi-clave-definitiva' }).expect(200);
    await agent.get('/api/auth/me').expect(200);
    await other.get('/api/auth/me').expect(401);
  });

  it.each(['corta', 'aaaaaaaaaaaaaaaa'])('rechaza una débil: %s', async (newPassword) => {
    const agent = await t.loginAs('analyst');
    await agent.post('/api/auth/password').send({ currentPassword: PASSWORD, newPassword }).expect(400);
  });
});

describe('protecciones HTTP', () => {
  it('rechaza escrituras desde otro origen', async () => {
    const agent = await t.loginAs('admin');
    await agent.post('/api/auth/logout').set('Origin', 'https://malicioso.example').expect(403);
    await agent.get('/api/auth/me').expect(200);
  });

  it('rechaza una escritura de otro sitio sin Origin', () =>
    request(t.app).post('/api/auth/logout').set('Sec-Fetch-Site', 'cross-site').expect(403));

  it('envía cabeceras de seguridad y no permite guardar en caché', async () => {
    const res = await request(t.app).get('/api/auth/me').expect(401);
    expect(res.headers['content-security-policy']).toContain("default-src 'none'");
    expect(res.headers['content-security-policy']).toContain("frame-ancestors 'none'");
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.headers['x-powered-by']).toBeUndefined();
  });

  it('responde 400 a un JSON mal formado, sin filtrar detalles', async () => {
    const res = await t.client().post('/api/auth/login').set('Content-Type', 'application/json').send('{"a":').expect(400);
    expect(res.body.error.message).toBe('No se pudo leer el contenido enviado');
  });

  it.each(['/api/users', '/api/assets', '/api/findings', '/api/findings/1', '/api/findings/export.csv', '/api/metrics', '/api/audit', '/api/audit/verify', '/api/sla'])(
    '%s exige sesión', (path) => request(t.app).get(path).expect(401));
});
