import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router';
import { ErrorNotice, Field, Notice, PageHeader, QueryView } from '../components/ui.jsx';
import { api } from '../lib/api.js';
import { ENVIRONMENT } from '../lib/labels.js';

export function ImportPage() {
  const client = useQueryClient();
  const assets = useQuery({ queryKey: ['assets'], queryFn: () => api('/assets') });
  const upload = useMutation({
    mutationFn: async ({ assetId, file }) => {
      let report;
      try {
        report = JSON.parse(await file.text());
      } catch {
        throw new Error('El archivo no es un JSON válido');
      }
      return { assetId, ...(await api('/findings/import/npm-audit', { method: 'POST', body: { assetId, report } })) };
    },
    onSuccess: () => client.invalidateQueries(),
  });
  const onSubmit = (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    upload.mutate({ assetId: Number(form.get('assetId')), file: form.get('file') });
  };
  const result = upload.data;
  return (
    <>
      <PageHeader title="Importar npm audit" />
      <QueryView query={assets}>
        {({ items }) => (
          <form onSubmit={onSubmit} className="stack narrow">
            <p>Genera el reporte en tu proyecto con <code>npm audit --json &gt; reporte.json</code>. Cada aviso se registra una sola vez por activo, aunque lo importes de nuevo.</p>
            <Field label="Activo afectado">
              {(p) => <select {...p} name="assetId" defaultValue="" required><option value="" disabled>Elige un activo</option>{items.map((a) => <option key={a.id} value={a.id}>{a.name} ({ENVIRONMENT[a.environment]})</option>)}</select>}
            </Field>
            <Field label="Reporte">{(p) => <input {...p} name="file" type="file" accept=".json,application/json" required />}</Field>
            <ErrorNotice error={upload.error} />
            <div className="actions"><button className="primary" disabled={upload.isPending}>Importar</button></div>
          </form>
        )}
      </QueryView>
      {result && (
        <Notice tone="success">
          Nuevos: {result.created}. Ya registrados: {result.duplicated}. <Link to={`/hallazgos?assetId=${result.assetId}&sort=score`}>Ver los hallazgos del activo</Link>
          {result.skipped.length > 0 && <><p>Estos avisos no traen un puntaje CVSS 3.1 y hay que registrarlos a mano:</p><ul>{result.skipped.map((s) => <li key={s.ref + s.title}><code>{s.ref}</code> {s.title}</li>)}</ul></>}
        </Notice>
      )}
    </>
  );
}
