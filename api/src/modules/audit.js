import { Router } from 'express';
import { z } from 'zod';
import { requireRole } from '../middleware/auth.js';
import { limitParams, pagination, validate } from '../middleware/validate.js';

const query = z.strictObject({
  ...pagination,
  action: z.string().regex(/^[a-z_.]{1,50}$/).optional(),
});

export function auditRouter({ db, audit }) {
  const router = Router();
  router.use(requireRole('admin', 'auditor'));

  router.get('/', validate({ query }), async (req, res) => {
    const { action } = req.valid.query;
    const where = action ? 'WHERE l.action = ?' : '';
    const params = action ? [action] : [];
    const [{ total }, items] = await Promise.all([
      db.one(`SELECT COUNT(*) AS total FROM audit_log l ${where}`, params),
      db.all(
        `SELECT l.id, l.created_at AS createdAt, l.action, l.entity, l.entity_id AS entityId,
                l.details, l.ip, u.name AS actorName
           FROM audit_log l LEFT JOIN users u ON u.id = l.actor_id
           ${where} ORDER BY l.id DESC LIMIT ? OFFSET ?`,
        [...params, ...limitParams(req.valid.query)],
      ),
    ]);
    res.json({ total, items: items.map((i) => ({ ...i, details: JSON.parse(i.details) })) });
  });

  router.get('/verify', async (_req, res) => res.json(await audit.verify(db)));

  return router;
}
