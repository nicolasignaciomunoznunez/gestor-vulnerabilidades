import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { Link, useSearchParams } from 'react-router';
import { PageHeader, Options, Pager, QueryView, Severity, Status } from '../components/ui.jsx';
import { api, queryString } from '../lib/api.js';
import { ENVIRONMENT, formatDate, formatDue, SEVERITY, STATUS } from '../lib/labels.js';
import { useCan, useSession } from '../lib/session.jsx';

const FILTERS = ['search', 'status', 'severity', 'assetId', 'mine', 'overdue'];
const PAGE_SIZE = 20;

export function FindingsPage() {
  const can = useCan();
  const { user } = useSession();
  // Los filtros viven en la URL: se pueden compartir y el botón Atrás funciona.
  const [params, setParams] = useSearchParams();
  const filters = Object.fromEntries(FILTERS.map((k) => [k, params.get(k) ?? '']));
  const sort = params.get('sort') ?? 'due';
  const page = Number(params.get('page') ?? 1);

  const query = queryString({ ...filters, sort, page, pageSize: PAGE_SIZE });
  const findings = useQuery({
    queryKey: ['findings', query],
    queryFn: () => api(`/findings?${query}`),
    placeholderData: keepPreviousData,
  });
  const assets = useQuery({ queryKey: ['assets'], queryFn: () => api('/assets'), enabled: can.seeAssets });

  const update = (changes) =>
    setParams((prev) => {
      const next = new URLSearchParams(prev);
      next.delete('page');
      for (const [key, value] of Object.entries(changes)) {
        if (value) next.set(key, value);
        else next.delete(key);
      }
      return next;
    });
  const hasFilters = FILTERS.some((k) => filters[k]);

  return (
    <>
      <PageHeader title="Hallazgos">
        <a className="button" href={`/api/findings/export.csv?${queryString(filters)}`}>Exportar CSV</a>
        {can.write && <Link className="button" to="/hallazgos/importar">Importar npm audit</Link>}
        {can.write && <Link className="button primary" to="/hallazgos/nuevo">Registrar hallazgo</Link>}
      </PageHeader>

      <div className="filters">
        <form role="search" onSubmit={(e) => { e.preventDefault(); update({ search: new FormData(e.currentTarget).get('search').trim() }); }}>
          <input key={filters.search} name="search" type="search" aria-label="Buscar" placeholder="Título, código, CVE o CWE" defaultValue={filters.search} maxLength={100} />
          <button>Buscar</button>
        </form>
        <select aria-label="Estado" value={filters.status} onChange={(e) => update({ status: e.target.value })}>
          <option value="">Todos los estados</option>
          <option value="active">Sin cerrar</option>
          <option value="review">Por revisar</option>
          <Options labels={STATUS} />
        </select>
        <select aria-label="Severidad" value={filters.severity} onChange={(e) => update({ severity: e.target.value })}>
          <option value="">Toda severidad</option>
          <Options labels={SEVERITY} />
        </select>
        {can.seeAssets && (
          <select aria-label="Activo" value={filters.assetId} onChange={(e) => update({ assetId: e.target.value })}>
            <option value="">Todos los activos</option>
            {assets.data?.items.map((a) => <option key={a.id} value={a.id}>{a.name} ({ENVIRONMENT[a.environment]})</option>)}
          </select>
        )}
        <select aria-label="Orden" value={sort} onChange={(e) => update({ sort: e.target.value })}>
          <option value="due">Vencen primero</option>
          <option value="score">Más graves primero</option>
          <option value="recent">Más recientes primero</option>
        </select>
        <label className="check"><input type="checkbox" checked={!!filters.overdue} onChange={(e) => update({ overdue: e.target.checked && 'true' })} /> Vencidos</label>
        {['admin', 'analyst'].includes(user.role) && (
          <label className="check"><input type="checkbox" checked={!!filters.mine} onChange={(e) => update({ mine: e.target.checked && 'true' })} /> Asignados a mí</label>
        )}
      </div>

      <QueryView query={findings}>
        {({ items, total }) => items.length === 0 ? (
          <div className="empty">
            <p>{hasFilters ? 'Ningún hallazgo coincide con estos filtros.' : 'Todavía no hay hallazgos.'}</p>
            {hasFilters && <button type="button" onClick={() => setParams({})}>Quitar filtros</button>}
          </div>
        ) : (
          <div className={findings.isPlaceholderData ? 'refreshing' : undefined}>
            <p className="muted count">{total === 1 ? '1 hallazgo' : `${total} hallazgos`}</p>
            <div className="table-wrap">
              <table className="findings">
                <thead><tr><th>Hallazgo</th><th>Severidad</th><th>Estado</th><th>Responsable</th><th>Plazo</th></tr></thead>
                <tbody>
                  {items.map((f) => (
                    <tr key={f.id}>
                      <td className="cell-title"><Link to={`/hallazgos/${f.id}`}>{f.title}</Link><small><code>{f.code}</code> {f.assetName}</small></td>
                      <td><Severity severity={f.severity} score={f.cvssScore} /></td>
                      <td><Status status={f.status} /></td>
                      <td>{f.assigneeName ?? <span className="muted">Sin asignar</span>}</td>
                      <td className={f.overdue ? 'overdue' : undefined} title={formatDate(f.dueAt)}>{formatDue(f) ?? <span className="muted">Sin plazo activo</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager page={page} pageSize={PAGE_SIZE} total={total} onChange={(p) => update({ page: String(p) })} />
          </div>
        )}
      </QueryView>
    </>
  );
}
