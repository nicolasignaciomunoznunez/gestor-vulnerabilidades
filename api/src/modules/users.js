import { Router } from 'express';
import { z } from 'zod';
import { conflict, notFound } from '../lib/errors.js';
import { ACCOUNT_LIMITED } from '../lib/login-attempts.js';
import { hashPassword, temporaryPassword } from '../lib/passwords.js';
import { requireRole } from '../middleware/auth.js';
import { idParams, validate } from '../middleware/validate.js';

const role = z.enum(['admin', 'analyst', 'developer', 'auditor']);
const createBody = z.strictObject({
  email: z.email().max(254).toLowerCase(),
  name: z.string().trim().min(2).max(120),
  role,
});
const updateBody = z
  .strictObject({ name: z.string().trim().min(2).max(120), role, active: z.boolean() })
  .partial()
  .refine((v) => Object.keys(v).length > 0, 'Indica al menos un cambio');

const COLUMNS = `id, email, name, role, active, must_change_password AS mustChangePassword,
  ${ACCOUNT_LIMITED} AS limited, created_at AS createdAt`;
const toUser = (row) => ({
  ...row,
  active: Boolean(row.active),
  limited: Boolean(row.limited),
  mustChangePassword: Boolean(row.mustChangePassword),
});

export function usersRouter({ db, audit, sessions, attempts }) {
  const router = Router();

  // Lista mínima para asignar hallazgos: no expone correos ni el estado de las cuentas.
  router.get('/assignable', requireRole('admin', 'analyst'), async (_req, res) => {
    const items = await db.all(
      "SELECT id, name, role FROM users WHERE active AND role <> 'auditor' ORDER BY name",
    );
    res.json({ items });
  });

  router.use(requireRole('admin'));

  router.get('/', async (_req, res) => {
    const rows = await db.all(`SELECT ${COLUMNS} FROM users ORDER BY name`);
    res.json({ items: rows.map(toUser) });
  });

  router.post('/', validate({ body: createBody }), async (req, res) => {
    const { email, name, role: userRole } = req.valid.body;
    const password = temporaryPassword();
    const passwordHash = await hashPassword(password);
    const user = await db.transaction(async (tx) => {
      const { insertId } = await tx
        .run('INSERT INTO users (email, name, role, password_hash) VALUES (?, ?, ?, ?)', [
          email, name, userRole, passwordHash,
        ])
        .catch(onDuplicateEmail);
      await audit.record(tx, {
        actorId: req.user.id, action: 'user.created', entity: 'user', entityId: insertId,
        details: { role: userRole }, ip: req.ip,
      });
      return tx.one(`SELECT ${COLUMNS} FROM users WHERE id = ?`, [insertId]);
    });
    // Única vez que se muestra: en la base queda solo el hash.
    res.status(201).json({ user: toUser(user), temporaryPassword: password });
  });

  router.patch('/:id', validate({ params: idParams, body: updateBody }), async (req, res) => {
    const { id } = req.valid.params;
    const changes = req.valid.body;
    const user = await db.transaction(async (tx) => {
      // Se bloquean todos los administradores para que dos cambios simultáneos no dejen a cero.
      const admins = await tx.all("SELECT id FROM users WHERE role = 'admin' AND active FOR UPDATE");
      const before = await tx.one('SELECT id, name, role, active FROM users WHERE id = ? FOR UPDATE', [id]);
      if (!before) throw notFound('El usuario no existe');

      const after = { ...before, active: Boolean(before.active), ...changes };
      const stopsBeingAdmin = after.role !== 'admin' || !after.active;
      if (stopsBeingAdmin && admins.length === 1 && admins[0].id === id) {
        throw conflict('Debe quedar al menos un administrador activo', 'last_admin');
      }

      await tx.run('UPDATE users SET name = ?, role = ?, active = ? WHERE id = ?', [
        after.name, after.role, after.active, id,
      ]);
      if (!after.active) await sessions.destroyAll(tx, id);
      await audit.record(tx, {
        actorId: req.user.id, action: 'user.updated', entity: 'user', entityId: id,
        details: changes, ip: req.ip,
      });
      return tx.one(`SELECT ${COLUMNS} FROM users WHERE id = ?`, [id]);
    });
    res.json({ user: toUser(user) });
  });

  router.post('/:id/reset-password', validate({ params: idParams }), async (req, res) => {
    const { id } = req.valid.params;
    const password = temporaryPassword();
    const passwordHash = await hashPassword(password);
    await db.transaction(async (tx) => {
      const user = await tx.one('SELECT email FROM users WHERE id = ? FOR UPDATE', [id]);
      if (!user) throw notFound('El usuario no existe');
      await tx.run('UPDATE users SET password_hash = ?, must_change_password = TRUE WHERE id = ?', [passwordHash, id]);
      await attempts.clear(tx, user.email);
      await sessions.destroyAll(tx, id);
      await audit.record(tx, {
        actorId: req.user.id, action: 'user.password_reset', entity: 'user', entityId: id, ip: req.ip,
      });
    });
    res.json({ temporaryPassword: password });
  });

  return router;
}

function onDuplicateEmail(error) {
  if (error.code === 'ER_DUP_ENTRY') throw conflict('Ya existe una cuenta con ese correo');
  throw error;
}
