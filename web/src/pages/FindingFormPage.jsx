import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import { CvssPicker } from '../components/CvssPicker.jsx';
import { ErrorNotice, Field, PageHeader, QueryView } from '../components/ui.jsx';
import { api } from '../lib/api.js';
import { ENVIRONMENT, ROLE } from '../lib/labels.js';

const DEFAULT_VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N';

export function FindingFormPage() {
  const { id } = useParams();
  const existing = useQuery({
    queryKey: ['finding', id, 'edit'],
    queryFn: () => api(`/findings/${encodeURIComponent(id)}`),
    enabled: Boolean(id),
    // Una recarga en segundo plano no debe cambiar la versión de lo que se está editando.
    staleTime: Infinity,
    gcTime: 0,
  });
  return (
    <>
      <PageHeader title={id ? 'Editar hallazgo' : 'Registrar hallazgo'} />
      {id ? <QueryView query={existing}>{({ finding }) => <FindingForm finding={finding} />}</QueryView> : <FindingForm />}
    </>
  );
}

function FindingForm({ finding }) {
  const navigate = useNavigate();
  const client = useQueryClient();
  const [vector, setVector] = useState(finding?.cvssVector ?? DEFAULT_VECTOR);
  const assets = useQuery({ queryKey: ['assets'], queryFn: () => api('/assets') });
  const people = useQuery({ queryKey: ['assignable'], queryFn: () => api('/users/assignable') });

  const save = useMutation({
    mutationFn: (body) => finding
      ? api(`/findings/${finding.id}`, { method: 'PUT', body: { ...body, version: finding.version } })
      : api('/findings', { method: 'POST', body }),
    onSuccess: ({ finding: saved }) => {
      client.invalidateQueries();
      navigate(`/hallazgos/${saved.id}`);
    },
  });
  const onSubmit = (event) => {
    event.preventDefault();
    const form = Object.fromEntries(new FormData(event.currentTarget));
    save.mutate({
      title: form.title,
      description: form.description,
      remediation: form.remediation,
      cve: form.cve.trim().toUpperCase(),
      cwe: form.cwe.trim().toUpperCase(),
      assetId: Number(form.assetId),
      assigneeId: form.assigneeId ? Number(form.assigneeId) : null,
      cvssVector: vector,
    });
  };

  const ready = assets.data && people.data ? { assets: assets.data.items, people: people.data.items } : null;
  return (
    <QueryView query={{ data: ready, error: assets.error ?? people.error }}>
      {({ assets: assetList, people: peopleList }) => assetList.length === 0 ? (
        <div className="empty"><p>Antes de registrar un hallazgo hace falta un activo.</p><Link className="button primary" to="/activos">Ir a activos</Link></div>
      ) : (
        <form onSubmit={onSubmit} className="stack wide">
          <Field label="Título" hint="Qué falla y dónde, en una línea.">{(p) => <input {...p} name="title" defaultValue={finding?.title} minLength={5} maxLength={200} required />}</Field>
          <div className="columns">
            <Field label="Activo">
              {(p) => (
                <select {...p} name="assetId" defaultValue={finding?.assetId ?? ''} required>
                  <option value="" disabled>Elige un activo</option>
                  {assetList.map((a) => <option key={a.id} value={a.id}>{a.name} ({ENVIRONMENT[a.environment]})</option>)}
                </select>
              )}
            </Field>
            <Field label="Responsable">
              {(p) => (
                <select {...p} name="assigneeId" defaultValue={finding?.assigneeId ?? ''}>
                  <option value="">Sin asignar</option>
                  {/* Quien fue desactivado sigue como opción mientras no se reasigne. */}
                  {finding?.assigneeId && !peopleList.some((u) => u.id === finding.assigneeId) && <option value={finding.assigneeId}>{finding.assigneeName} (inactivo)</option>}
                  {peopleList.map((u) => <option key={u.id} value={u.id}>{u.name} ({ROLE[u.role]})</option>)}
                </select>
              )}
            </Field>
            <Field label="CWE (opcional)">{(p) => <input {...p} name="cwe" placeholder="CWE-89" defaultValue={finding?.cwe ?? ''} />}</Field>
            <Field label="CVE (opcional)">{(p) => <input {...p} name="cve" placeholder="CVE-2024-12345" defaultValue={finding?.cve ?? ''} />}</Field>
          </div>
          <CvssPicker vector={vector} current={finding?.cvssScore} onChange={setVector} />
          <Field label="Descripción" hint="Pasos para reproducirlo, evidencia e impacto.">{(p) => <textarea {...p} name="description" rows={7} defaultValue={finding?.description} maxLength={10000} required />}</Field>
          <Field label="Cómo corregirlo (opcional)">{(p) => <textarea {...p} name="remediation" rows={4} defaultValue={finding?.remediation} maxLength={10000} />}</Field>
          <ErrorNotice error={save.error} />
          <div className="actions">
            <Link className="button" to={finding ? `/hallazgos/${finding.id}` : '/hallazgos'}>Cancelar</Link>
            <button className="primary" disabled={save.isPending}>{finding ? 'Guardar cambios' : 'Registrar hallazgo'}</button>
          </div>
        </form>
      )}
    </QueryView>
  );
}
