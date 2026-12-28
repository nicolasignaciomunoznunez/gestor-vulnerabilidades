import { calculate } from '@gv/cvss';
import { loadConfig } from '../src/config.js';
import { createDb } from '../src/db.js';
import { createAudit } from '../src/lib/audit.js';
import { hashPassword, temporaryPassword } from '../src/lib/passwords.js';
import { dueDate, readSla } from '../src/modules/sla.js';

/** Datos de demostración, todos ficticios. No se ejecuta sobre una base que ya tenga cuentas. */
const config = loadConfig();
const db = createDb(config.db);
const audit = createAudit(config.auditKey);
const password = process.env.SEED_PASSWORD ?? temporaryPassword();

const USERS = [
  ['admin@demo.cl', 'Antonia Rivas', 'admin'],
  ['analista@demo.cl', 'Bruno Salas', 'analyst'],
  ['desarrollo@demo.cl', 'Camila Torres', 'developer'],
  ['desarrollo2@demo.cl', 'Diego Fuentes', 'developer'],
  ['auditoria@demo.cl', 'Elena Vidal', 'auditor'],
];
const ASSETS = [
  ['Portal de clientes', 'web', 'production', 'critical', 'Sitio público donde los clientes revisan sus pedidos'],
  ['API de pagos', 'api', 'production', 'critical', 'Procesa cobros y devoluciones'],
  ['Intranet', 'web', 'production', 'medium', 'Uso interno de recursos humanos'],
  ['Base de datos de pedidos', 'database', 'production', 'high', 'MySQL con réplica de lectura'],
  ['App móvil', 'mobile', 'staging', 'high', 'Versión en pruebas para Android y iOS'],
];
const V = (rest) => `CVSS:3.1/${rest}`;
// [título, activo, CWE, vector, días desde el registro, estado, responsable, días que tomó cerrarlo]
const FINDINGS = [
  ['Inyección SQL en el buscador de pedidos', 0, 'CWE-89', V('AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 10, 'in_progress', 2],
  ['Un cliente puede ver pedidos de otro cambiando el id', 0, 'CWE-639', V('AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N'), 12, 'open', 2],
  ['XSS reflejado en el parámetro de búsqueda', 0, 'CWE-79', V('AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 40, 'fixed', 3],
  ['Webhook de pagos sin verificar la firma', 1, 'CWE-347', V('AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N'), 34, 'in_progress', 3],
  ['Mensajes de error con trazas internas', 1, 'CWE-209', V('AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N'), 20, 'open', null],
  ['Sin límite de intentos al iniciar sesión', 2, 'CWE-307', V('AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N'), 25, 'open', 2],
  ['Carga de archivos sin validar el tipo', 2, 'CWE-434', V('AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H'), 5, 'open', 3],
  ['TLS 1.0 habilitado en el balanceador', 0, 'CWE-326', V('AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N'), 60, 'risk_accepted', null],
  ['Respaldo de la base accesible en la red interna', 3, 'CWE-538', V('AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'), 3, 'open', 2],
  ['Token de sesión guardado sin cifrar en el teléfono', 4, 'CWE-312', V('AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N'), 15, 'in_progress', 3],
  ['Falta la cabecera X-Frame-Options', 2, 'CWE-1021', V('AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N'), 30, 'false_positive', null],
  ['Contraseña por defecto en el panel de la réplica', 3, 'CWE-1392', V('AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 70, 'closed', 2, 2],
  ['Redirección abierta al cerrar sesión', 0, 'CWE-601', V('AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 66, 'closed', 3, 21],
  ['Deserialización insegura en la cola de cobros', 1, 'CWE-502', V('AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H'), 58, 'closed', 2, 12],
  ['Cookies sin el atributo Secure', 2, 'CWE-614', V('AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N'), 50, 'closed', 3, 30],
  ['SSRF en la vista previa de enlaces', 2, 'CWE-918', V('AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N'), 45, 'closed', 2, 38],
  ['Clave de API publicada en el repositorio', 1, 'CWE-798', V('AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N'), 28, 'closed', 3, 1],
  ['Asignación masiva al editar el perfil', 0, 'CWE-915', V('AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N'), 24, 'closed', 2, 9],
];
const DAY = 86_400_000;

try {
  if (await db.one('SELECT id FROM users LIMIT 1')) {
    console.error('La base ya tiene cuentas: no se cargaron los datos de demostración.');
    process.exitCode = 1;
  } else {
    await db.transaction(load);
    console.log(`Datos de demostración cargados.\n\nCuentas (contraseña para todas: ${password})`);
    for (const [email, , role] of USERS) console.log(`  ${email.padEnd(22)} ${role}`);
  }
} finally {
  await db.close();
}

async function load(tx) {
  const passwordHash = await hashPassword(password);
  const users = [];
  for (const [email, name, role] of USERS) {
    const { insertId } = await tx.run(
      'INSERT INTO users (email, name, role, password_hash, must_change_password) VALUES (?, ?, ?, ?, FALSE)',
      [email, name, role, passwordHash],
    );
    users.push(insertId);
  }
  const assets = [];
  for (const asset of ASSETS) {
    const { insertId } = await tx.run(
      'INSERT INTO assets (name, type, environment, criticality, description) VALUES (?, ?, ?, ?, ?)',
      asset,
    );
    assets.push(insertId);
  }

  const sla = await readSla(tx);
  const [adminId, analystId] = users;
  const at = (days) => new Date(Date.now() - days * DAY);
  for (const [title, asset, cwe, vector, age, status, assignee, took] of FINDINGS) {
    const cvss = calculate(vector);
    const opened = at(age);
    const assigneeId = assignee === null ? null : users[assignee];
    const solved = status === 'fixed' || status === 'closed';
    const { insertId } = await tx.run(
      `INSERT INTO findings (asset_id, title, description, remediation, cwe, cvss_vector, cvss_score, severity,
              status, assignee_id, created_by, submitted_by, created_at, opened_at, due_at, risk_accepted_until, closed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        assets[asset], title,
        `Detectado durante una revisión de ${ASSETS[asset][0]}. Los datos de este hallazgo son ficticios.`,
        'Corregir la causa y agregar una prueba automática que evite que el problema vuelva.',
        cwe, cvss.vector, cvss.score, cvss.severity, status, assigneeId, analystId,
        solved ? assigneeId : status === 'false_positive' ? analystId : null, opened, opened, dueDate(sla, cvss.severity, opened),
        status === 'risk_accepted' ? at(-60) : null,
        status === 'closed' ? at(age - took) : null,
      ],
    );
    const event = (author, body, from, to, when) =>
      tx.run(
        `INSERT INTO finding_events (finding_id, author_id, kind, body, from_status, to_status, created_at)
         VALUES (?, ?, 'status', ?, ?, ?, ?)`,
        [insertId, author, body, from, to, when],
      );
    if (status === 'risk_accepted') {
      await event(adminId, 'El balanceador se reemplaza el próximo trimestre.', 'open', status, at(age - 1));
    } else if (status === 'false_positive') {
      await event(analystId, 'El sitio ya se protege con frame-ancestors en CSP.', 'open', 'dismissal_review', at(age - 1));
      await event(adminId, 'Confirmado con las cabeceras de producción.', 'dismissal_review', status, at(age - 2));
    } else if (status !== 'open') {
      const end = took ?? age;
      await event(assigneeId, '', 'open', 'in_progress', at(age - end * 0.3));
      if (solved) await event(assigneeId, 'Corregido y con prueba de regresión.', 'in_progress', 'fixed', at(age - end * 0.7));
      if (status === 'closed') await event(analystId, 'Se repitió el ataque y ya no funciona.', 'fixed', 'closed', at(age - end));
    }
  }
  await audit.record(tx, {
    action: 'demo.seeded', entity: 'system', details: { users: users.length, findings: FINDINGS.length },
  });
}
