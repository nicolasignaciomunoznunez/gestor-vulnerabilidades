import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router';
import { SeverityBars, TrendChart } from '../components/charts.jsx';
import { PageHeader, QueryView, Severity } from '../components/ui.jsx';
import { api } from '../lib/api.js';
import { ENVIRONMENT, formatDue } from '../lib/labels.js';
import { useCan } from '../lib/session.jsx';

export function DashboardPage() {
  const can = useCan();
  const metrics = useQuery({ queryKey: ['metrics'], queryFn: () => api('/metrics') });
  const urgent = useQuery({ queryKey: ['findings', 'urgent'], queryFn: () => api('/findings?overdue=true&pageSize=5') });
  return (
    <>
      <PageHeader title="Resumen" />
      <QueryView query={metrics}>
        {(m) => (
          <>
            <dl className="tiles">
              <Tile label="Con plazo vencido" to="/hallazgos?overdue=true" value={m.totals.overdue} alert={m.totals.overdue > 0} />
              <Tile label="Pendientes de corregir" to="/hallazgos?status=active" value={m.totals.pending} />
              <Tile label="Por verificar" to="/hallazgos?status=fixed" value={m.totals.toVerify} />
              <Tile label="Días promedio de cierre" value={m.averageDaysToClose === null ? 'Sin datos' : Math.round(m.averageDaysToClose)} />
              <Tile label="Cerrados dentro del plazo" value={m.onTimeRate === null ? 'Sin datos' : `${Math.round(m.onTimeRate * 100)} %`} />
            </dl>
            <div className="grid-2">
              <section className="panel"><h2>Sin cerrar, por severidad</h2><SeverityBars data={m.bySeverity} /></section>
              <section className="panel"><h2>Registrados y cerrados por semana</h2><TrendChart data={m.trend} /></section>
              <section className="panel">
                <h2>Atender primero</h2>
                <QueryView query={urgent}>
                  {({ items }) => items.length === 0 ? <p className="muted">Ningún plazo vencido.</p> : (
                    <ul className="rows">
                      {items.map((f) => (
                        <li key={f.id}>
                          <Link to={`/hallazgos/${f.id}`}>{f.title}</Link>
                          <span><Severity severity={f.severity} score={f.cvssScore} /> <span className="overdue">{formatDue(f)}</span></span>
                        </li>
                      ))}
                    </ul>
                  )}
                </QueryView>
              </section>
              <section className="panel">
                <h2>Activos con más hallazgos sin cerrar</h2>
                {m.topAssets.length === 0 ? <p className="muted">Ningún hallazgo sin cerrar.</p> : (
                  <ul className="rows">
                    {m.topAssets.map((a) => (
                      <li key={a.id}>
                        {can.seeAssets ? <Link to={`/hallazgos?status=active&assetId=${a.id}`}>{a.name}</Link> : a.name}
                        <span><span className="muted">{ENVIRONMENT[a.environment]}</span> <b className="num">{a.count}</b></span>
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            </div>
          </>
        )}
      </QueryView>
    </>
  );
}

const Tile = ({ label, value, to, alert }) => (
  <div className={alert ? 'tile alert' : 'tile'}>
    <dt>{label}</dt>
    <dd>{to ? <Link to={to}>{value}</Link> : value}</dd>
  </div>
);
