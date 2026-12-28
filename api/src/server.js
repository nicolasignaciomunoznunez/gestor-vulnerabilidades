import { pino } from 'pino';
import { createApp } from './app.js';
import { loadConfig } from './config.js';
import { createDb } from './db.js';

const config = loadConfig();
const logger = pino({ level: config.logLevel });
const db = createDb(config.db);

const server = createApp({ db, config, logger }).listen(config.port, (error) => {
  if (error) throw error;
  logger.info({ port: config.port }, 'servidor iniciado');
});

// Termina las solicitudes en curso antes de cerrar, para que un despliegue no las corte.
for (const signal of ['SIGTERM', 'SIGINT']) {
  process.once(signal, () => {
    logger.info({ signal }, 'cerrando');
    server.close(async () => {
      await db.close();
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  });
}
