import { createHash } from 'node:crypto';
import { ipKeyGenerator } from 'express-rate-limit';

const PER_SOURCE = { limit: 5, minutes: 15 };
const PER_ACCOUNT = { limit: 50, minutes: 60 };
const TRUSTED_DAYS = 30;
const ACCOUNT = '*';

const accountKey = (email) => createHash('sha256').update(email).digest();

/**
 * Límite de intentos por cuenta.
 *
 * El intento se descuenta antes de verificar la contraseña, con la fila bloqueada: si se anotara
 * después, muchos intentos simultáneos pasarían todos antes del primer fallo.
 *
 * Se cuenta por dirección para que un tercero no pueda bloquear al dueño. El total de la cuenta
 * frena un ataque repartido entre muchas direcciones, y no afecta a aquellas desde donde ya se
 * ingresó con éxito hace poco.
 */
export function createLoginAttempts(db) {
  return {
    /** Reserva un intento. Devuelve null si no quedan. */
    reserve: (email, ip) =>
      db.transaction(async (tx) => {
        const key = accountKey(email);
        const source = ipKeyGenerator(ip);
        const own = await take(tx, key, source, PER_SOURCE);
        if (!own.allowed) return null;
        if (!own.trusted && !(await take(tx, key, ACCOUNT, PER_ACCOUNT)).allowed) return null;
        return { key, source, counted: !own.trusted };
      }, { retries: 3 }),

    /** Tras un ingreso correcto: limpia los fallos de esa dirección y devuelve el intento al total. */
    async succeed(tx, { key, source, counted }) {
      await tx.run(
        `UPDATE login_attempts SET failures = 0, last_success_at = UTC_TIMESTAMP(3)
          WHERE account_key = ? AND source = ?`,
        [key, source],
      );
      if (counted) {
        await tx.run(
          'UPDATE login_attempts SET failures = failures - 1 WHERE account_key = ? AND source = ? AND failures > 0',
          [key, ACCOUNT],
        );
      }
    },

    clear: (tx, email) => tx.run('DELETE FROM login_attempts WHERE account_key = ?', [accountKey(email)]),

    /** Borra lo que ya no influye. No espera filas en uso, para no frenar otros ingresos. */
    async purge() {
      await db.transaction(async (tx) => {
        const stale = await tx.all(
          `SELECT account_key AS accountKey, source FROM login_attempts
            WHERE window_start < UTC_TIMESTAMP(3) - INTERVAL 1 DAY
              AND (last_success_at IS NULL OR last_success_at < UTC_TIMESTAMP(3) - INTERVAL ${TRUSTED_DAYS} DAY)
            LIMIT 500 FOR UPDATE SKIP LOCKED`,
        );
        for (const row of stale) {
          await tx.run('DELETE FROM login_attempts WHERE account_key = ? AND source = ?', [row.accountKey, row.source]);
        }
      });
    },
  };

  async function take(tx, key, source, { limit, minutes }) {
    // Crea la fila si falta y, si existe, la bloquea hasta terminar la transacción.
    await tx.run(
      `INSERT INTO login_attempts (account_key, source, window_start) VALUES (?, ?, UTC_TIMESTAMP(3))
       ON DUPLICATE KEY UPDATE
         failures = IF(window_start < UTC_TIMESTAMP(3) - INTERVAL ${minutes} MINUTE, 0, failures),
         window_start = IF(window_start < UTC_TIMESTAMP(3) - INTERVAL ${minutes} MINUTE OR failures = 0,
                           UTC_TIMESTAMP(3), window_start)`,
      [key, source],
    );
    const { affectedRows } = await tx.run(
      'UPDATE login_attempts SET failures = failures + 1 WHERE account_key = ? AND source = ? AND failures < ?',
      [key, source, limit],
    );
    const { trusted } = await tx.one(
      `SELECT COALESCE(last_success_at > UTC_TIMESTAMP(3) - INTERVAL ${TRUSTED_DAYS} DAY, 0) AS trusted
         FROM login_attempts WHERE account_key = ? AND source = ?`,
      [key, source],
    );
    return { allowed: affectedRows === 1, trusted: Boolean(trusted) };
  }
}

/** Expresión SQL: la cuenta agotó su total y solo entra desde direcciones conocidas. */
export const ACCOUNT_LIMITED = `EXISTS (
  SELECT 1 FROM login_attempts la
   WHERE la.account_key = UNHEX(SHA2(users.email, 256)) AND la.source = '${ACCOUNT}'
     AND la.failures >= ${PER_ACCOUNT.limit}
     AND la.window_start > UTC_TIMESTAMP(3) - INTERVAL ${PER_ACCOUNT.minutes} MINUTE)`;
