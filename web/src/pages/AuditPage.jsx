import { keepPreviousData, useMutation, useQuery } from '@tanstack/react-query';
import { useSearchParams } from 'react-router';
import { ErrorNotice, Notice, Options, PageHeader, Pager, QueryView } from '../components/ui.jsx';
import { api, queryString } from '../lib/api.js';
import { ACTION, formatDateTime } from '../lib/labels.js';

const PAGE_SIZE = 50;

export function AuditPage() {
  const [params, setParams] = useSearchParams();
  const page = Number(params.get('page') ?? 1);
  const action = params.get('action') ?? '';
  const query = queryString({ action, page, pageSize: PAGE_SIZE });
  const log = useQuery({ queryKey: ['audit', query], queryFn: () => api(`/audit?${query}`), placeholderData: keepPreviousData });
  const check = useMutation({ mutationFn: () => api('/audit/verify') });
  const go = (next) => setParams(queryString({ action, ...next }));

  return (
    <>
      <PageHeader title="Auditoría"><button type="button" onClick={() => check.mutate()} disabled={check.isPending}>Comprobar integridad</button></PageHeader>
      <ErrorNotice error={check.error} />
      {check.data && (check.data.valid
        ? <Notice tone="success">Registro íntegro: los {check.data.checked} movimientos calzan con su firma.</Notice>
        : <Notice tone="error">{check.data.reason === 'extra' ? `Hay movimientos agregados sin firma, desde el ${check.data.brokenAt}.`
          : check.data.brokenAt ? `El registro fue alterado a partir del movimiento ${check.data.brokenAt}.` : 'La cabecera del registro fue alterada.'}</Notice>)}
      <div className="filters">
        <select aria-label="Acción" value={action} onChange={(e) => go({ action: e.target.value })}>
          <option value="">Todas las acciones</option><Options labels={ACTION} />
        </select>
      </div>
      <QueryView query={log}>
        {({ items, total }) => items.length === 0 ? <div className="empty"><p>No hay movimientos de este tipo.</p></div> : (
          <>
            <div className="table-wrap">
              <table>
                <thead><tr><th className="num">N.º</th><th>Fecha</th><th>Persona</th><th>Acción</th><th>Detalle</th><th>IP</th></tr></thead>
                <tbody>
                  {items.map((i) => (
                    <tr key={i.id}>
                      <td className="num">{i.id}</td><td className="nowrap">{formatDateTime(i.createdAt)}</td>
                      <td>{i.actorName ?? <span className="muted">Sistema</span>}</td><td>{ACTION[i.action] ?? i.action}</td>
                      <td className="audit-details">{i.entityId && <span className="muted">{i.entity} {i.entityId} </span>}{Object.keys(i.details).length > 0 && <code>{JSON.stringify(i.details)}</code>}</td>
                      <td><code>{i.ip}</code></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager page={page} pageSize={PAGE_SIZE} total={total} onChange={(p) => go({ page: p })} />
          </>
        )}
      </QueryView>
    </>
  );
}
