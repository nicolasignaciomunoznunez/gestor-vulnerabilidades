import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import mysql from 'mysql2/promise';
import { createAudit } from './lib/audit.js';

const DIRECTORY = join(import.meta.dirname, '../migrations');

// Permisos de la cuenta de la aplicación: sin DDL, y la auditoría solo se puede leer y agregar.
const GRANTS = {
  users: 'SELECT, INSERT, UPDATE',
  sessions: 'SELECT, INSERT, UPDATE, DELETE',
  login_attempts: 'SELECT, INSERT, UPDATE, DELETE',
  assets: 'SELECT, INSERT, UPDATE',
  sla_policies: 'SELECT, UPDATE',
  findings: 'SELECT, INSERT, UPDATE',
  finding_events: 'SELECT, INSERT',
  audit_log: 'SELECT, INSERT',
  audit_head: 'SELECT, UPDATE',
};

/**
 * Crea la base, aplica las migraciones pendientes y ajusta los permisos de la aplicación.
 * Se ejecuta con una cuenta administradora distinta de la que usa la API.
 */
export async function migrate({ admin, app, auditKey }) {
  const connection = await mysql.createConnection({ ...admin, multipleStatements: true, timezone: 'Z' });
  const database = connection.escapeId(app.database);
  try {
    await connection.query(`CREATE DATABASE IF NOT EXISTS ${database} CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci`);
    await connection.query(`USE ${database}`);
    await connection.query(
      `CREATE TABLE IF NOT EXISTS schema_migrations (
         name VARCHAR(100) NOT NULL PRIMARY KEY,
         applied_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3))`,
    );
    const [rows] = await connection.query('SELECT name FROM schema_migrations');
    const applied = new Set(rows.map((r) => r.name));
    const pending = (await readdir(DIRECTORY)).filter((f) => f.endsWith('.sql') && !applied.has(f)).sort();
    for (const name of pending) {
      await connection.query(await readFile(join(DIRECTORY, name), 'utf8'));
      await connection.execute('INSERT INTO schema_migrations (name) VALUES (?)', [name]);
    }

    await connection.query("CREATE USER IF NOT EXISTS ?@'%' IDENTIFIED BY ?", [app.user, app.password]);
    for (const [table, privileges] of Object.entries(GRANTS)) {
      await connection.query(`GRANT ${privileges} ON ${database}.${table} TO ?@'%'`, [app.user]);
    }
    await createAudit(auditKey).init({ run: (sql, params) => connection.execute(sql, params) });
    return pending;
  } finally {
    await connection.end();
  }
}
