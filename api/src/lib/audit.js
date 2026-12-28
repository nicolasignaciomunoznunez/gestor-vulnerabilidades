import { createHmac, timingSafeEqual } from 'node:crypto';

/**
 * Auditoría a prueba de manipulación.
 *
 * Cada registro lleva HMAC(clave, hash anterior + contenido). Editar, borrar o reordenar una fila
 * rompe la cadena desde ese punto. La cabecera guarda el último id y hash con su propio HMAC: así
 * se detecta que falten registros al final o que haya otros agregados después. La clave vive fuera
 * de la base de datos: quien solo tenga acceso a MySQL no puede recalcular la cadena.
 *
 * Queda un caso que la base sola no puede revelar: borrar los últimos registros y reponer una
 * cabecera antigua, que es auténtica. Para eso están las marcas (`checkpoint`), que se guardan
 * fuera de la base y se comparan con ella.
 */
const GENESIS = Buffer.alloc(32);

const hmac = (key, ...parts) => {
  const mac = createHmac('sha256', key);
  for (const part of parts) mac.update(part);
  return mac.digest();
};

const rowHash = (key, previous, row) =>
  hmac(
    key,
    'row',
    previous,
    JSON.stringify([
      Number(row.id),
      row.createdAt.toISOString(),
      row.actorId,
      row.action,
      row.entity,
      row.entityId,
      row.details,
      row.ip,
    ]),
  );

const headMac = (key, id, hash) => hmac(key, 'head', String(id), hash);

export function createAudit(key) {
  return { init, record, verify, checkpoint };

  async function init(db) {
    await db.run(
      'INSERT IGNORE INTO audit_head (singleton, last_id, last_hash, mac) VALUES (1, 0, ?, ?)',
      [GENESIS, headMac(key, 0, GENESIS)],
    );
  }

  /**
   * Debe llamarse dentro de la transacción que audita y como última escritura: el bloqueo de la
   * cabecera ordena los registros, y tomarlo siempre al final evita interbloqueos.
   */
  async function record(tx, { actorId = null, action, entity, entityId = null, details = {}, ip = null }) {
    const head = await tx.one(
      'SELECT last_id AS lastId, last_hash AS lastHash FROM audit_head WHERE singleton = 1 FOR UPDATE',
    );
    const row = {
      id: head.lastId + 1,
      createdAt: new Date(),
      actorId,
      action,
      entity,
      entityId,
      details: JSON.stringify(details),
      ip,
    };
    const hash = rowHash(key, head.lastHash, row);
    await tx.run(
      `INSERT INTO audit_log (id, created_at, actor_id, action, entity, entity_id, details, ip, hash)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [row.id, row.createdAt, actorId, action, entity, entityId, row.details, ip, hash],
    );
    await tx.run('UPDATE audit_head SET last_id = ?, last_hash = ?, mac = ? WHERE singleton = 1', [
      row.id,
      hash,
      headMac(key, row.id, hash),
    ]);
  }

  /** Copia firmada de la cabecera, para guardarla fuera de la base. */
  async function checkpoint(db) {
    const head = await db.one('SELECT last_id AS id, last_hash AS hash, mac FROM audit_head WHERE singleton = 1');
    return { id: head.id, hash: head.hash.toString('hex'), mac: head.mac.toString('hex') };
  }

  /**
   * Recorre la cadena por lotes. Devuelve el primer registro que no calza, si lo hay.
   * Todo se lee en una transacción: con REPEATABLE READ, cabecera y registros son del mismo instante.
   */
  function verify(db, { checkpoints = [], batchSize = 1000 } = {}) {
    return db.transaction((tx) => verifySnapshot(tx, checkpoints, batchSize));
  }

  async function verifySnapshot(db, checkpoints, batchSize) {
    const head = await db.one(
      'SELECT last_id AS lastId, last_hash AS lastHash, mac FROM audit_head WHERE singleton = 1',
    );
    if (!head || !timingSafeEqual(head.mac, headMac(key, head.lastId, head.lastHash))) {
      return { valid: false, checked: 0, brokenAt: null, reason: 'head' };
    }

    const marks = new Map();
    for (const { id, hash, mac } of checkpoints) {
      const hashBytes = Buffer.from(hash, 'hex');
      const macBytes = Buffer.from(mac, 'hex');
      if (macBytes.length !== 32 || !timingSafeEqual(macBytes, headMac(key, id, hashBytes))) {
        return { valid: false, checked: 0, brokenAt: null, reason: 'checkpoint' };
      }
      if (id > head.lastId) return { valid: false, checked: 0, brokenAt: head.lastId + 1, reason: 'rollback' };
      marks.set(id, hashBytes);
    }

    let previous = GENESIS;
    let lastId = 0;
    while (lastId < head.lastId) {
      const rows = await db.all(
        `SELECT id, created_at AS createdAt, actor_id AS actorId, action, entity,
                entity_id AS entityId, details, ip, hash
           FROM audit_log WHERE id > ? AND id <= ? ORDER BY id LIMIT ${Number(batchSize)}`,
        [lastId, head.lastId],
      );
      if (rows.length === 0) break;
      for (const row of rows) {
        const intact =
          row.id === lastId + 1 && timingSafeEqual(row.hash, rowHash(key, previous, row));
        if (!intact) {
          return { valid: false, checked: lastId, brokenAt: lastId + 1, reason: 'row' };
        }
        // La cadena es auténtica pero no es la misma que se marcó: se borró y se siguió escribiendo.
        if (marks.has(row.id) && !marks.get(row.id).equals(row.hash)) {
          return { valid: false, checked: lastId, brokenAt: row.id, reason: 'rollback' };
        }
        previous = row.hash;
        lastId = row.id;
      }
    }
    if (lastId !== head.lastId || !previous.equals(head.lastHash)) {
      return { valid: false, checked: lastId, brokenAt: lastId + 1, reason: 'truncated' };
    }
    const extra = await db.one('SELECT id FROM audit_log WHERE id > ? OR id < 1 ORDER BY id LIMIT 1', [head.lastId]);
    if (extra) return { valid: false, checked: lastId, brokenAt: extra.id, reason: 'extra' };
    return { valid: true, checked: lastId, brokenAt: null, reason: null };
  }
}
