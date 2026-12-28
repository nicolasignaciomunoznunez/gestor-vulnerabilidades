import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Link } from 'react-router';
import { Dialog, ErrorNotice, Field, Options, PageHeader, QueryView } from '../components/ui.jsx';
import { api } from '../lib/api.js';
import { ASSET_TYPE, ENVIRONMENT, SEVERITY } from '../lib/labels.js';
import { useCan } from '../lib/session.jsx';

const { critical, high, medium, low } = SEVERITY;
const CRITICALITY = { critical, high, medium, low };

export function AssetsPage() {
  const can = useCan();
  const [editing, setEditing] = useState(null);
  const assets = useQuery({ queryKey: ['assets'], queryFn: () => api('/assets') });
  return (
    <>
      <PageHeader title="Activos">{can.write && <button type="button" className="primary" onClick={() => setEditing({})}>Registrar activo</button>}</PageHeader>
      <QueryView query={assets}>
        {({ items }) => items.length === 0 ? <div className="empty"><p>Registra los sistemas que quieres proteger.</p></div> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Activo</th><th>Tipo</th><th>Ambiente</th><th>Criticidad</th><th className="num">Sin cerrar</th>{can.write && <th><span className="sr-only">Acciones</span></th>}</tr></thead>
              <tbody>
                {items.map((a) => (
                  <tr key={a.id}>
                    <td className="cell-title"><Link to={`/hallazgos?assetId=${a.id}`}>{a.name}</Link><small>{a.description}</small></td>
                    <td>{ASSET_TYPE[a.type]}</td><td>{ENVIRONMENT[a.environment]}</td><td>{CRITICALITY[a.criticality]}</td>
                    <td className="num">{a.openFindings}</td>
                    {can.write && <td className="num"><button type="button" className="quiet" aria-label={`Editar ${a.name}`} onClick={() => setEditing(a)}>Editar</button></td>}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </QueryView>
      {editing && <AssetDialog asset={editing} onClose={() => setEditing(null)} />}
    </>
  );
}

function AssetDialog({ asset, onClose }) {
  const client = useQueryClient();
  const save = useMutation({
    mutationFn: (body) => api(asset.id ? `/assets/${asset.id}` : '/assets', { method: asset.id ? 'PUT' : 'POST', body }),
    onSuccess: () => { client.invalidateQueries(); onClose(); },
  });
  const select = (name, label, labels, initial) => (
    <Field label={label}>{(p) => <select {...p} name={name} defaultValue={asset[name] ?? initial}><Options labels={labels} /></select>}</Field>
  );
  return (
    <Dialog title={asset.id ? 'Editar activo' : 'Registrar activo'} onClose={onClose}>
      <form className="stack" onSubmit={(e) => { e.preventDefault(); save.mutate(Object.fromEntries(new FormData(e.currentTarget))); }}>
        <Field label="Nombre">{(p) => <input {...p} name="name" defaultValue={asset.name} minLength={2} maxLength={120} required />}</Field>
        <div className="columns">
          {select('type', 'Tipo', ASSET_TYPE, 'web')}
          {select('environment', 'Ambiente', ENVIRONMENT, 'production')}
        </div>
        {select('criticality', 'Criticidad', CRITICALITY, 'medium')}
        <Field label="Descripción (opcional)">{(p) => <textarea {...p} name="description" rows={3} maxLength={500} defaultValue={asset.description} />}</Field>
        <ErrorNotice error={save.error} />
        <div className="actions"><button type="button" onClick={onClose}>Cancelar</button><button className="primary" disabled={save.isPending}>Guardar activo</button></div>
      </form>
    </Dialog>
  );
}
