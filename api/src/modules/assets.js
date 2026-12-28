import { Router } from 'express';
import { z } from 'zod';
import { conflict, notFound } from '../lib/errors.js';
import { requireRole } from '../middleware/auth.js';
import { ACTIVE } from './findings.js';
import { idParams, validate } from '../middleware/validate.js';

const body = z.strictObject({
  name: z.string().trim().min(2).max(120),
  type: z.enum(['web', 'api', 'mobile', 'server', 'database', 'network', 'other']),
  environment: z.enum(['production', 'staging', 'development']),
  criticality: z.enum(['low', 'medium', 'high', 'critical']),
  description: z.string().trim().max(500).default(''),
});

const SELECT = `SELECT a.id, a.name, a.type, a.environment, a.criticality, a.description,
    a.created_at AS createdAt,
    (SELECT COUNT(*) FROM findings f
      WHERE f.asset_id = a.id AND ${ACTIVE}) AS openFindings
  FROM assets a`;

export function assetsRouter({ db, audit }) {
  const router = Router();
  const canWrite = requireRole('admin', 'analyst');

  router.get('/', requireRole('admin', 'analyst', 'auditor'), async (_req, res) => {
    res.json({ items: await db.all(`${SELECT} ORDER BY a.name, a.environment`) });
  });

  router.post('/', canWrite, validate({ body }), async (req, res) => {
    const a = req.valid.body;
    const asset = await db.transaction(async (tx) => {
      const { insertId } = await tx
        .run('INSERT INTO assets (name, type, environment, criticality, description) VALUES (?, ?, ?, ?, ?)', [
          a.name, a.type, a.environment, a.criticality, a.description,
        ])
        .catch(onDuplicate);
      await audit.record(tx, {
        actorId: req.user.id, action: 'asset.created', entity: 'asset', entityId: insertId,
        details: { name: a.name, environment: a.environment }, ip: req.ip,
      });
      return tx.one(`${SELECT} WHERE a.id = ?`, [insertId]);
    });
    res.status(201).json({ asset });
  });

  router.put('/:id', canWrite, validate({ params: idParams, body }), async (req, res) => {
    const { id } = req.valid.params;
    const a = req.valid.body;
    const asset = await db.transaction(async (tx) => {
      const exists = await tx.one('SELECT id FROM assets WHERE id = ? FOR UPDATE', [id]);
      if (!exists) throw notFound('El activo no existe');
      await tx
        .run('UPDATE assets SET name = ?, type = ?, environment = ?, criticality = ?, description = ? WHERE id = ?', [
          a.name, a.type, a.environment, a.criticality, a.description, id,
        ])
        .catch(onDuplicate);
      await audit.record(tx, {
        actorId: req.user.id, action: 'asset.updated', entity: 'asset', entityId: id, details: a, ip: req.ip,
      });
      return tx.one(`${SELECT} WHERE a.id = ?`, [id]);
    });
    res.json({ asset });
  });

  return router;
}

function onDuplicate(error) {
  if (error.code === 'ER_DUP_ENTRY') throw conflict('Ya existe un activo con ese nombre en ese ambiente');
  throw error;
}
