import { Router } from 'express';
import { OVERDUE, visibility } from './findings.js';

const WEEKS = 12;

export function metricsRouter({ db }) {
  const router = Router();

  router.get('/', async (req, res) => {
    // Las mismas reglas de visibilidad del listado: un desarrollador solo ve sus propias cifras.
    const scope = visibility(req.user);
    const [totals, bySeverity, resolution, opened, closed, assets] = await Promise.all([
      db.one(
        `SELECT COUNT(*) AS total,
                COALESCE(SUM(f.status IN ('open', 'in_progress')), 0) AS pending,
                COALESCE(SUM(f.status = 'fixed'), 0) AS toVerify,
                COALESCE(SUM(${OVERDUE}), 0) AS overdue,
                COALESCE(SUM(f.status = 'risk_accepted'), 0) AS riskAccepted
           FROM findings f WHERE ${scope.sql}`,
        scope.params,
      ),
      db.all(
        `SELECT f.severity, COUNT(*) AS count, SUM(${OVERDUE}) AS overdue
           FROM findings f
          WHERE ${scope.sql} AND f.status IN ('open', 'in_progress', 'fixed') GROUP BY f.severity`,
        scope.params,
      ),
      db.one(
        `SELECT AVG(TIMESTAMPDIFF(HOUR, f.opened_at, f.closed_at)) / 24 AS averageDays,
                AVG(f.closed_at <= f.due_at) AS onTimeRate
           FROM findings f WHERE ${scope.sql} AND f.status = 'closed'`,
        scope.params,
      ),
      weekly('created_at', scope),
      weekly('closed_at', scope),
      db.all(
        `SELECT a.id, a.name, a.environment, COUNT(*) AS count
           FROM findings f JOIN assets a ON a.id = f.asset_id
          WHERE ${scope.sql} AND f.status IN ('open', 'in_progress', 'fixed')
          GROUP BY a.id ORDER BY count DESC, a.name LIMIT 5`,
        scope.params,
      ),
    ]);

    res.json({
      totals: mapNumbers(totals),
      bySeverity: ['critical', 'high', 'medium', 'low', 'none'].map((severity) => {
        const row = bySeverity.find((r) => r.severity === severity);
        return { severity, count: Number(row?.count ?? 0), overdue: Number(row?.overdue ?? 0) };
      }),
      averageDaysToClose: resolution.averageDays,
      onTimeRate: resolution.onTimeRate,
      trend: lastWeeks().map((week) => ({
        week,
        opened: opened.get(week) ?? 0,
        closed: closed.get(week) ?? 0,
      })),
      topAssets: assets,
    });
  });

  // `column` es siempre una constante de este archivo.
  async function weekly(column, scope) {
    const rows = await db.all(
      `SELECT DATE_FORMAT(f.${column} - INTERVAL WEEKDAY(f.${column}) DAY, '%Y-%m-%d') AS week, COUNT(*) AS count
         FROM findings f WHERE ${scope.sql} AND f.${column} >= ? GROUP BY week`,
      [...scope.params, `${lastWeeks()[0]} 00:00:00`],
    );
    return new Map(rows.map((r) => [r.week, r.count]));
  }

  return router;
}

const mapNumbers = (row) => Object.fromEntries(Object.entries(row).map(([k, v]) => [k, Number(v)]));

/** Lunes de las últimas semanas, en UTC, de la más antigua a la actual. */
function lastWeeks(now = new Date()) {
  const monday = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - ((now.getUTCDay() + 6) % 7));
  return Array.from({ length: WEEKS }, (_, i) =>
    new Date(monday - (WEEKS - 1 - i) * 7 * 86_400_000).toISOString().slice(0, 10),
  );
}
