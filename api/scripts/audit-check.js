import { appendFile, readFile } from 'node:fs/promises';
import { loadConfig } from '../src/config.js';
import { createDb } from '../src/db.js';
import { createAudit } from '../src/lib/audit.js';

/**
 * Comprueba la auditoría contra las marcas anteriores y agrega una nueva. El archivo debe vivir
 * fuera del servidor de MySQL; conviene ejecutarlo a diario y alertar si termina con error.
 */
const [file] = process.argv.slice(2);
if (!file) {
  console.error('Uso: npm run audit:check -- ruta/marcas.jsonl');
  process.exit(1);
}

const config = loadConfig();
const db = createDb(config.db);
const audit = createAudit(config.auditKey);
try {
  const text = await readFile(file, 'utf8').catch((error) => {
    if (error.code === 'ENOENT') return '';
    throw error;
  });
  const checkpoints = text.split('\n').filter(Boolean).map((line) => JSON.parse(line));
  // Se toma antes de verificar: así la marca nueva queda cubierta por la misma revisión.
  const next = await audit.checkpoint(db);
  const result = await audit.verify(db, { checkpoints: [...checkpoints, next] });
  if (result.valid) {
    await appendFile(file, `${JSON.stringify({ ...next, at: new Date().toISOString() })}\n`);
    console.log(`Auditoría íntegra: ${result.checked} registros y ${checkpoints.length} marcas anteriores.`);
  } else {
    console.error(`La auditoría fue alterada (${result.reason}), desde el registro ${result.brokenAt ?? 'desconocido'}.`);
    process.exitCode = 2;
  }
} finally {
  await db.close();
}
