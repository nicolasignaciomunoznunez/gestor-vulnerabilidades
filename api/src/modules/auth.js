import { Router } from 'express';
import { z } from 'zod';
import { badRequest, conflict, unauthorized } from '../lib/errors.js';
import { hashPassword, newPasswordSchema, verifyPassword } from '../lib/passwords.js';
import { requireAuth } from '../middleware/auth.js';
import { limiter } from '../middleware/security.js';
import { validate } from '../middleware/validate.js';

// El mismo texto en todos los casos: decir que la cuenta está limitada confirmaría que existe.
const LOGIN_FAILED =
  'Correo o contraseña incorrectos. Después de cinco intentos fallidos hay que esperar 15 minutos.';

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

// `condition` y `lock` son siempre constantes de este archivo.
const findAccount = (executor, condition, value, lock = '') =>
  executor.one(
    `SELECT id, email, name, role, password_hash AS passwordHash, active,
            must_change_password AS mustChangePassword
       FROM users WHERE ${condition} ${lock}`,
    [value],
  );

export function authRouter({ db, audit, sessions, attempts, config }) {
  const router = Router();
  const throttle = limiter(config.loginRateLimit, 15 * 60 * 1000);
  const authenticated = requireAuth(sessions, { allowTemporaryPassword: true });

  router.post('/login', throttle, validate({ body: loginBody }), async (req, res) => {
    const { email, password } = req.valid.body;
    const attempt = await attempts.reserve(email, req.ip);
    const account = await findAccount(db, 'email = ?', email);
    // Se verifica siempre, también sin cuenta o sin intentos, para no revelar cuál es el caso.
    const matches = await verifyPassword(account?.passwordHash, password);

    const user = attempt && matches ? await openSession(res, account, attempt, req.ip) : null;
    if (!user) {
      await db.transaction((tx) =>
        audit.record(tx, {
          action: 'auth.login_failed', entity: 'user', entityId: account?.id ?? null, ip: req.ip,
        }),
      );
      throw unauthorized(LOGIN_FAILED);
    }
    // Es solo limpieza: si falla, el ingreso ya está hecho.
    await attempts.purge().catch((err) => req.log.warn({ err }, 'no se limpiaron los intentos antiguos'));
    res.json({ user: publicUser(user) });
  });

  /**
   * Abre la sesión solo si la cuenta sigue como cuando se verificó la contraseña. Bloquear la fila
   * ordena este paso con un cambio de contraseña simultáneo, que cierra todas las sesiones: sin
   * esto, la sesión podría crearse justo después del cierre y quedar viva con la clave antigua.
   */
  function openSession(res, verified, attempt, ip) {
    return db.transaction(async (tx) => {
      const user = await findAccount(tx, 'id = ?', verified.id, 'FOR UPDATE');
      if (!user.active || user.passwordHash !== verified.passwordHash) return null;
      await attempts.succeed(tx, attempt);
      await sessions.create(tx, res, user.id);
      await audit.record(tx, { actorId: user.id, action: 'auth.login', entity: 'user', entityId: user.id, ip });
      return user;
    });
  }

  router.get('/me', authenticated, (req, res) => res.json({ user: publicUser(req.user) }));

  router.post('/logout', async (req, res) => {
    await sessions.destroy(req, res);
    res.status(204).end();
  });

  router.post('/password', throttle, authenticated, validate({ body: passwordBody }), async (req, res) => {
    const { currentPassword, newPassword } = req.valid.body;
    const { passwordHash } = await findAccount(db, 'id = ?', req.user.id);
    if (!(await verifyPassword(passwordHash, currentPassword))) {
      throw badRequest('La contraseña actual no es correcta');
    }
    if (currentPassword === newPassword) throw badRequest('La contraseña nueva debe ser distinta');

    const newHash = await hashPassword(newPassword);
    await db.transaction(async (tx) => {
      const current = await findAccount(tx, 'id = ?', req.user.id, 'FOR UPDATE');
      if (current.passwordHash !== passwordHash) {
        throw conflict('Tu contraseña cambió mientras tanto. Inicia sesión de nuevo.');
      }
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
