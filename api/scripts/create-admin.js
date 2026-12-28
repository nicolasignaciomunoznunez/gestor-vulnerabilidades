import { createDb } from '../src/db.js';
import { loadConfig } from '../src/config.js';
import { createAudit } from '../src/lib/audit.js';
import { hashPassword, temporaryPassword } from '../src/lib/passwords.js';

const [email, ...nameParts] = process.argv.slice(2);
const name = nameParts.join(' ');
if (!email?.includes('@') || !name) {
  console.error('Uso: npm run user:admin -- correo@empresa.cl Nombre Apellido');
  process.exit(1);
}

const config = loadConfig();
const db = createDb(config.db);
const password = temporaryPassword();
try {
  await db.transaction(async (tx) => {
    const { insertId } = await tx.run(
      "INSERT INTO users (email, name, role, password_hash) VALUES (?, ?, 'admin', ?)",
      [email.toLowerCase(), name, await hashPassword(password)],
    );
    await createAudit(config.auditKey).record(tx, {
      action: 'user.created', entity: 'user', entityId: insertId, details: { role: 'admin', source: 'cli' },
    });
  });
  console.log(`Administrador creado: ${email}\nContraseña temporal: ${password}`);
} catch (error) {
  if (error.code !== 'ER_DUP_ENTRY') throw error;
  console.error('Ya existe una cuenta con ese correo');
  process.exitCode = 1;
} finally {
  await db.close();
}
