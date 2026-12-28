import { Router } from 'express';
import { z } from 'zod';
import { badRequest, unauthorized } from '../lib/errors.js';
import { hashPassword, newPasswordSchema, verifyPassword } from '../lib/passwords.js';
import { requireAuth } from '../middleware/auth.js';
import { limiter } from '../middleware/security.js';
import { validate } from '../middleware/validate.js';

const MAX_FAILURES = 5;
const LOCK_MINUTES = 15;

const loginBody = z.strictObject({
  email: z.email().max(254).toLowerCase(),
  password: z.string().min(1).max(128),
});
const passwordBody = z.strictObject({
  currentPassword: z.string().min(1).max(128),
  newPassword: newPasswordSchema,
});

const publicUser = ({ id, email, name, role, mustChangePassword }) => ({
  id,
  email,
  name,
  role,
  mustChangePassword: Boolean(mustChangePassword),
});

export function authRouter({ db, audit, sessions, config }) {
  const router = Router();
  const throttle = limiter(config.loginRateLimit, 15 * 60 * 1000);
  const authenticated = requireAuth(sessions, { allowTemporaryPassword: true });

  router.post('/login', throttle, validate({ body: loginBody }), async (req, res) => {
    const { email, password } = req.valid.body;
    const user = await db.one(
      `SELECT id, email, name, role, password_hash AS passwordHash, active,
              must_change_password AS mustChangePassword,
              COALESCE(locked_until > UTC_TIMESTAMP(3), 0) AS locked
         FROM users WHERE email = ?`,
      [email],
    );
    // Se verifica siempre, también sin cuenta o bloqueada, para no revelar cuál es el caso.
    const matches = await verifyPassword(user?.passwordHash, password);

    if (!matches || !user.active || user.locked) {
      if (user) await registerFailure(user, req.ip);
      throw unauthorized('Correo o contraseña incorrectos');
    }

    await db.transaction(async (tx) => {
      await tx.run('UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?', [user.id]);
      await sessions.create(tx, res, user.id);
      await audit.record(tx, {
        actorId: user.id, action: 'auth.login', entity: 'user', entityId: user.id, ip: req.ip,
      });
    });
    res.json({ user: publicUser(user) });
  });

  async function registerFailure(user, ip) {
    await db.transaction(async (tx) => {
      // Estando bloqueada no se suma: si no, un atacante podría extender el bloqueo sin fin.
      if (!user.locked) {
        await tx.run('UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ?', [user.id]);
        await tx.run(
          `UPDATE users SET failed_logins = 0, locked_until = UTC_TIMESTAMP(3) + INTERVAL ${LOCK_MINUTES} MINUTE
            WHERE id = ? AND failed_logins >= ${MAX_FAILURES}`,
          [user.id],
        );
      }
      await audit.record(tx, {
        action: 'auth.login_failed', entity: 'user', entityId: user.id, ip,
      });
    });
  }

  router.get('/me', authenticated, (req, res) => res.json({ user: publicUser(req.user) }));

  router.post('/logout', async (req, res) => {
    await sessions.destroy(req, res);
    res.status(204).end();
  });

  router.post('/password', throttle, authenticated, validate({ body: passwordBody }), async (req, res) => {
    const { currentPassword, newPassword } = req.valid.body;
    const { passwordHash } = await db.one(
      'SELECT password_hash AS passwordHash FROM users WHERE id = ?',
      [req.user.id],
    );
    if (!(await verifyPassword(passwordHash, currentPassword))) {
      throw badRequest('La contraseña actual no es correcta');
    }
    if (currentPassword === newPassword) throw badRequest('La contraseña nueva debe ser distinta');

    const newHash = await hashPassword(newPassword);
    await db.transaction(async (tx) => {
      await tx.run('UPDATE users SET password_hash = ?, must_change_password = FALSE WHERE id = ?', [
        newHash,
        req.user.id,
      ]);
      // Cierra las demás sesiones, por si el cambio se debe a una cuenta comprometida.
      await sessions.destroyAll(tx, req.user.id);
      await sessions.create(tx, res, req.user.id);
      await audit.record(tx, {
        actorId: req.user.id, action: 'auth.password_changed', entity: 'user', entityId: req.user.id, ip: req.ip,
      });
    });
    res.json({ user: publicUser({ ...req.user, mustChangePassword: false }) });
  });

  return router;
}
