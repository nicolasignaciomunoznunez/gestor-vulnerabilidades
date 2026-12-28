import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import cookieParser from 'cookie-parser';
import express from 'express';
import { pinoHttp } from 'pino-http';
import { createAudit } from './lib/audit.js';
import { createLoginAttempts } from './lib/login-attempts.js';
import { createSessions } from './lib/sessions.js';
import { requireAuth } from './middleware/auth.js';
import { errorHandler, notFoundHandler } from './middleware/errors.js';
import { csrfGuard, limiter, securityHeaders } from './middleware/security.js';
import { assetsRouter } from './modules/assets.js';
import { auditRouter } from './modules/audit.js';
import { authRouter } from './modules/auth.js';
import { findingsRouter } from './modules/findings.js';
import { metricsRouter } from './modules/metrics.js';
import { slaRouter } from './modules/sla.js';
import { usersRouter } from './modules/users.js';

const WEB_DIST = join(import.meta.dirname, '../../web/dist');
const IMPORT_PATH = '/api/findings/import/npm-audit';

export function createApp({ db, config, logger }) {
  const audit = createAudit(config.auditKey);
  const sessions = createSessions({ db, secure: config.cookieSecure });
  const attempts = createLoginAttempts(db);
  const context = { db, config, audit, sessions, attempts };

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', config.trustProxy);

  app.use(
    pinoHttp({
      logger,
      genReqId: () => randomUUID(),
      // Lista cerrada de campos: así una cookie o contraseña no puede llegar al registro.
      serializers: { req: ({ id, method, url }) => ({ id, method, url: url.split('?')[0] }), res: ({ statusCode }) => ({ statusCode }) },
    }),
  );
  app.use(securityHeaders(config));

  app.get('/api/health', async (_req, res) => {
    await db.one('SELECT 1 AS ok');
    res.json({ status: 'ok' });
  });

  const api = express.Router();
  api.use((_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  api.use(limiter(config.apiRateLimit, 60_000));
  api.use(csrfGuard(config.origin));
  api.use(cookieParser());
  // La importación tiene su propio lector, con otro límite y posterior a la autorización.
  const parseJson = express.json({ limit: '100kb' });
  api.use((req, res, next) => (req.originalUrl === IMPORT_PATH ? next() : parseJson(req, res, next)));

  api.use('/auth', authRouter(context));
  api.use(requireAuth(sessions));
  api.use('/users', usersRouter(context));
  api.use('/assets', assetsRouter(context));
  api.use('/findings', findingsRouter(context));
  api.use('/metrics', metricsRouter(context));
  api.use('/sla', slaRouter(context));
  api.use('/audit', auditRouter(context));
  api.use(notFoundHandler);
  app.use('/api', api);

  if (existsSync(WEB_DIST)) {
    app.use(express.static(WEB_DIST, { index: false }));
    // Las rutas de la web las resuelve React.
    app.get('/{*path}', (_req, res) => res.sendFile(join(WEB_DIST, 'index.html')));
  }

  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}
