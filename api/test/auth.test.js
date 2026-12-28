import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createLoginAttempts } from '../src/lib/login-attempts.js';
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

  // Con TRUST_PROXY=1 cada prueba elige la dirección de origen.
  describe('límite de intentos por cuenta', () => {
    let p;
    beforeAll(async () => { p = await startApp({ TRUST_PROXY: '1' }); });
    afterAll(() => p.stop());
    const from = (ip, email, password = PASSWORD) =>
      p.client().post('/api/auth/login').set('X-Forwarded-For', ip).send({ email, password });
    const failTimes = async (n, ip, email) => {
      for (let i = 0; i < n; i += 1) await from(ip, email, 'otra-clave').expect(401);
    };

    it('tras cinco fallos rechaza la clave correcta, hasta que pasan 15 minutos', async () => {
      const user = await p.addUser('analyst');
      await failTimes(5, '192.0.2.1', user.email);
      await from('192.0.2.1', user.email).expect(401);
      await p.root.query('UPDATE login_attempts SET window_start = window_start - INTERVAL 16 MINUTE');
      await from('192.0.2.1', user.email).expect(200);
    });

    it('de 60 intentos simultáneos solo se admiten cinco', async () => {
      const attempts = createLoginAttempts(p.db);
      const reserved = await Promise.all(
        Array.from({ length: 60 }, () => attempts.reserve('simultaneo@ejemplo.cl', '192.0.2.2')));
      expect(reserved.filter(Boolean)).toHaveLength(5);
    });

    it('una ráfaga por HTTP agota los intentos sin errores internos', async () => {
      const user = await p.addUser('analyst');
      const statuses = await Promise.all(
        Array.from({ length: 60 }, () => from('192.0.2.3', user.email, 'otra-clave').then((r) => r.status)));
      expect(new Set(statuses)).toEqual(new Set([401]));
      await from('192.0.2.3', user.email).expect(401);
    });

    it('un tercero no deja fuera al dueño', async () => {
      const user = await p.addUser('analyst');
      await failTimes(6, '198.51.100.7', user.email);
      await from('192.0.2.4', user.email).expect(200);
    });

    it('frena un ataque repartido, sin afectar una dirección ya conocida', async () => {
      const user = await p.addUser('analyst');
      await from('192.0.2.5', user.email).expect(200);
      for (let i = 0; i < 10; i += 1) {
        await Promise.all(Array.from({ length: 5 }, () => from(`203.0.113.${i}`, user.email, 'otra-clave').expect(401)));
      }
      await from('203.0.113.99', user.email).expect(401);
      await from('192.0.2.5', user.email).expect(200);
    });

    it('cuenta juntas las direcciones de un mismo bloque IPv6', async () => {
      const user = await p.addUser('analyst');
      for (let i = 1; i <= 5; i += 1) await from(`2001:db8::${i}`, user.email, 'otra-clave').expect(401);
      await from('2001:db8::99', user.email).expect(401);
    });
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

  it('un ingreso en curso no sobrevive al cambio de contraseña', async () => {
    const agent = await t.loginAs('analyst');
    // Se retiene la fila de la cuenta para que el ingreso quede detenido después de verificar la clave.
    await t.root.beginTransaction();
    await t.root.execute('SELECT id FROM users WHERE id = ? FOR UPDATE', [agent.user.id]);
    const pending = login(agent.user.email).then((r) => r.status);
    await new Promise((resolve) => { setTimeout(resolve, 400); });
    await t.root.execute("UPDATE users SET password_hash = 'otra' WHERE id = ?", [agent.user.id]);
    await t.root.commit();
    expect(await pending).toBe(401);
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
