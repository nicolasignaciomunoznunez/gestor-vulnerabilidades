import { createHash, randomBytes } from 'node:crypto';

const ABSOLUTE_MS = 12 * 60 * 60 * 1000;
const IDLE_MINUTES = 60;

const sha256 = (value) => createHash('sha256').update(value).digest();

/** Sesiones opacas en base de datos: se revocan al instante, a diferencia de un JWT. */
export function createSessions({ db, secure }) {
  // El prefijo __Host- impide que un subdominio fije la cookie, pero exige HTTPS.
  const cookieName = secure ? '__Host-sid' : 'sid';
  const cookieOptions = { httpOnly: true, secure, sameSite: 'strict', path: '/' };

  return {
    async create(executor, res, userId) {
      const token = randomBytes(32).toString('base64url');
      await executor.run('DELETE FROM sessions WHERE expires_at < UTC_TIMESTAMP(3)');
      await executor.run('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)', [
        sha256(token),
        userId,
        new Date(Date.now() + ABSOLUTE_MS),
      ]);
      res.cookie(cookieName, token, { ...cookieOptions, maxAge: ABSOLUTE_MS });
    },

    async resolve(req) {
      const token = req.cookies[cookieName];
      if (typeof token !== 'string' || token.length !== 43) return null;
      const hash = sha256(token);
      const user = await db.one(
        `SELECT u.id, u.email, u.name, u.role, u.must_change_password AS mustChangePassword,
                s.last_seen_at < UTC_TIMESTAMP(3) - INTERVAL 1 MINUTE AS stale
           FROM sessions s JOIN users u ON u.id = s.user_id
          WHERE s.token_hash = ? AND u.active
            AND s.expires_at > UTC_TIMESTAMP(3)
            AND s.last_seen_at > UTC_TIMESTAMP(3) - INTERVAL ${IDLE_MINUTES} MINUTE`,
        [hash],
      );
      if (!user) return null;
      const { stale, ...rest } = user;
      // Como máximo una escritura por minuto y sesión.
      if (stale) {
        await db.run('UPDATE sessions SET last_seen_at = UTC_TIMESTAMP(3) WHERE token_hash = ?', [hash]);
      }
      return { ...rest, mustChangePassword: Boolean(user.mustChangePassword) };
    },

    async destroy(req, res) {
      const token = req.cookies[cookieName];
      if (typeof token === 'string') {
        await db.run('DELETE FROM sessions WHERE token_hash = ?', [sha256(token)]);
      }
      res.clearCookie(cookieName, cookieOptions);
    },

    destroyAll: (executor, userId) =>
      executor.run('DELETE FROM sessions WHERE user_id = ?', [userId]),
  };
}
