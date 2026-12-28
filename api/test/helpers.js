import { randomBytes } from 'node:crypto';
import mysql from 'mysql2/promise';
import { pino } from 'pino';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { createDb } from '../src/db.js';
import { hashPassword } from '../src/lib/passwords.js';
import { migrate } from '../src/migrate.js';

export const ORIGIN = 'http://localhost:5173';
export const PASSWORD = 'una-clave-de-prueba';
export const CRITICAL = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
export const MEDIUM = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N';

const passwordHash = await hashPassword(PASSWORD);

/**
 * Levanta la app sobre una base propia, con la cuenta de permisos mínimos. Cada archivo de pruebas
 * usa la suya, así corren en paralelo sin pisarse.
 */
export async function startApp(env = {}) {
  const suffix = randomBytes(5).toString('hex');
  const admin = {
    host: process.env.TEST_DB_HOST ?? '127.0.0.1',
    port: Number(process.env.TEST_DB_PORT ?? 3306),
    user: process.env.TEST_DB_ADMIN_USER ?? 'gv_admin',
    password: process.env.TEST_DB_ADMIN_PASSWORD ?? 'gv_admin_local',
    allowPublicKeyRetrieval: true,
  };
  const config = loadConfig({
    NODE_ENV: 'test',
    APP_ORIGIN: ORIGIN,
    DB_HOST: admin.host,
    DB_PORT: String(admin.port),
    DB_NAME: `gv_test_${suffix}`,
    DB_USER: `gv_${suffix}`,
    DB_PASSWORD: randomBytes(16).toString('hex'),
    AUDIT_HMAC_KEY: randomBytes(32).toString('hex'),
    LOGIN_RATE_LIMIT: '1000',
    API_RATE_LIMIT: '100000',
    LOG_LEVEL: 'silent',
    ...env,
  });
  await migrate({ admin, app: config.db, auditKey: config.auditKey });

  const db = createDb(config.db);
  // Conexión administradora: prepara escenarios que la app, por diseño, no puede crear.
  const root = await mysql.createConnection({ ...admin, database: config.db.database, timezone: 'Z' });
  const app = createApp({ db, config, logger: pino({ level: 'silent' }) });

  async function addUser(role, overrides = {}) {
    const user = {
      email: `${role}-${randomBytes(4).toString('hex')}@ejemplo.cl`,
      name: `Persona ${role}`,
      mustChangePassword: false,
      ...overrides,
    };
    const [{ insertId }] = await root.execute(
      'INSERT INTO users (email, name, role, password_hash, must_change_password) VALUES (?, ?, ?, ?, ?)',
      [user.email, user.name, role, passwordHash, user.mustChangePassword],
    );
    return { ...user, id: insertId, role };
  }

  const client = () => request.agent(app).set('Origin', ORIGIN);

  /** Crea una persona con ese rol y devuelve un cliente con la sesión iniciada. */
  async function loginAs(role, overrides) {
    const user = await addUser(role, overrides);
    const agent = client();
    await agent.post('/api/auth/login').send({ email: user.email, password: PASSWORD }).expect(200);
    return Object.assign(agent, { user });
  }

  async function addAsset(agent, name = `App ${randomBytes(4).toString('hex')}`) {
    const res = await agent
      .post('/api/assets')
      .send({ name, type: 'web', environment: 'production', criticality: 'high' })
      .expect(201);
    return res.body.asset;
  }

  async function addFinding(agent, fields = {}) {
    const assetId = fields.assetId ?? (await addAsset(agent)).id;
    const res = await agent
      .post('/api/findings')
      .send({ title: 'Inyección SQL en el buscador', description: 'Detalle', cvssVector: CRITICAL, ...fields, assetId })
      .expect(201);
    return res.body.finding;
  }

  async function stop() {
    await db.close();
    await root.query(`DROP DATABASE ${config.db.database}`);
    await root.query(`DROP USER ${config.db.user}`);
    await root.end();
  }

  return { app, db, root, config, client, addUser, loginAs, addAsset, addFinding, stop };
}
