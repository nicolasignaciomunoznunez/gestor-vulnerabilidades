import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Link, useParams } from 'react-router';
import { Dialog, ErrorNotice, Field, PageHeader, QueryView, Severity, Status } from '../components/ui.jsx';
import { api } from '../lib/api.js';
import { ENVIRONMENT, formatDate, formatDateTime, formatDue, STATUS, transitionLabel } from '../lib/labels.js';
import { useCan, useSession } from '../lib/session.jsx';

export function FindingPage() {
  const { id } = useParams();
  const query = useQuery({ queryKey: ['finding', id], queryFn: () => api(`/findings/${encodeURIComponent(id)}`) });
  return <QueryView query={query}>{(data) => <Detail {...data} />}</QueryView>;
}

function useRefresh(id) {
  const client = useQueryClient();
  return () => Promise.all([['finding', String(id)], ['findings'], ['metrics'], ['assets']].map((queryKey) => client.invalidateQueries({ queryKey })));
}

function Detail({ finding: f, events, transitions }) {
  const can = useCan();
  const [target, setTarget] = useState(null);
  const editable = can.write && ['open', 'in_progress'].includes(f.status);
  const due = formatDue(f);
  return (
    <>
      <p className="crumb"><Link to="/hallazgos">Hallazgos</Link> / <code>{f.code}</code></p>
      <PageHeader title={f.title}>
        {editable && <Link className="button" to={`/hallazgos/${f.id}/editar`}>Editar</Link>}
      </PageHeader>
      <div className="detail">
        <div className="detail-main">
          <section><h2>Descripción</h2><p className="prose">{f.description}</p></section>
          {f.remediation && <section><h2>Cómo corregirlo</h2><p className="prose">{f.remediation}</p></section>}
          <section>
            <h2>Historial</h2>
            <ol className="timeline">
              <li><p><b>{f.createdByName}</b> registró el hallazgo</p><time dateTime={f.createdAt}>{formatDateTime(f.createdAt)}</time></li>
              {events.map((e) => (
                <li key={e.id}>
                  <p><b>{e.authorName}</b> {e.kind === 'comment' ? 'comentó' : e.kind === 'severity' ? 'revisó la severidad' : <>cambió el estado de {STATUS[e.fromStatus]} a <Status status={e.toStatus} /></>}</p>
                  {e.body && <p className="prose">{e.body}</p>}
                  <time dateTime={e.createdAt}>{formatDateTime(e.createdAt)}</time>
                </li>
              ))}
            </ol>
            {can.participate && <CommentForm id={f.id} />}
          </section>
        </div>
        <aside className="facts">
          <Severity severity={f.severity} score={f.cvssScore} />
          {f.proposal && <Proposal finding={f} />}
          {transitions.length > 0 && (
            <div className="transitions">
              {transitions.map((t, i) => (
                <button key={t.to} type="button" className={i === 0 ? 'primary' : ''} onClick={() => setTarget(t)}>{transitionLabel(f.status, t.to)}</button>
              ))}
            </div>
          )}
          <dl>
            <dt>Estado</dt><dd><Status status={f.status} /></dd>
            {due && <><dt>Plazo</dt><dd className={f.overdue ? 'overdue' : undefined}>{due}<small>{formatDate(f.status === 'risk_accepted' ? f.riskAcceptedUntil : f.dueAt)}</small></dd></>}
            {f.closedAt && <><dt>Cerrado</dt><dd>{formatDate(f.closedAt)}</dd></>}
            <dt>Activo</dt><dd>{f.assetName}<small>{ENVIRONMENT[f.assetEnvironment]}</small></dd>
            <dt>Responsable</dt><dd>{f.assigneeName ?? 'Sin asignar'}</dd>
            {f.cve && <><dt>CVE</dt><dd><a href={`https://nvd.nist.gov/vuln/detail/${f.cve}`} target="_blank" rel="noreferrer">{f.cve}</a></dd></>}
            {f.cwe && <><dt>CWE</dt><dd><a href={`https://cwe.mitre.org/data/definitions/${f.cwe.slice(4)}.html`} target="_blank" rel="noreferrer">{f.cwe}</a></dd></>}
            <dt>Vector</dt><dd><code>{f.cvssVector}</code></dd>
          </dl>
        </aside>
      </div>
      {target && <TransitionDialog finding={f} transition={target} onClose={() => setTarget(null)} />}
    </>
  );
}

function Proposal({ finding }) {
  const { user } = useSession();
  const can = useCan();
  const refresh = useRefresh(finding.id);
  const { proposal } = finding;
  const own = proposal.byId === user.id;
  const resolve = useMutation({
    mutationFn: (approve) => api(`/findings/${finding.id}/severity`, { method: 'POST', body: { approve, version: finding.version } }),
    onSuccess: refresh,
    onError: (error) => { if (error.status === 409) refresh(); },
  });
  return (
    <div className="proposal">
      <p><b>{proposal.byName}</b> propone bajar a</p>
      <div><Severity severity={proposal.severity} score={proposal.score} /></div>
      <ErrorNotice error={resolve.error} />
      {can.write && (
        <div className="actions">
          {!own && <button type="button" disabled={resolve.isPending} onClick={() => resolve.mutate(true)}>Aprobar</button>}
          <button type="button" disabled={resolve.isPending} onClick={() => resolve.mutate(false)}>{own ? 'Retirar' : 'Rechazar'}</button>
        </div>
      )}
    </div>
  );
}

function TransitionDialog({ finding, transition, onClose }) {
  const refresh = useRefresh(finding.id);
  const change = useMutation({
    mutationFn: (body) => api(`/findings/${finding.id}/transitions`, { method: 'POST', body }),
    onSuccess: async () => { await refresh(); onClose(); },
    // Si otra persona lo cambió antes, se traen los datos nuevos detrás del aviso.
    onError: (error) => { if (error.status === 409) refresh(); },
  });
  const onSubmit = (event) => {
    event.preventDefault();
    const { note, acceptedUntil } = Object.fromEntries(new FormData(event.currentTarget));
    change.mutate({ to: transition.to, note, acceptedUntil, version: finding.version });
  };
  const today = new Date().toISOString().slice(0, 10);
  const label = transitionLabel(finding.status, transition.to);
  return (
    <Dialog title={label} onClose={onClose}>
      <form onSubmit={onSubmit} className="stack">
        <ErrorNotice error={change.error} />
        {transition.to === 'risk_accepted' && (
          <Field label="Aceptar hasta" hint="Después de esa fecha el hallazgo vuelve a aparecer como vencido.">
            {(p) => <input {...p} name="acceptedUntil" type="date" min={today} required />}
          </Field>
        )}
        <Field label={transition.noteRequired ? 'Justificación' : 'Comentario (opcional)'}>
          {(p) => <textarea {...p} name="note" rows={4} maxLength={5000} required={transition.noteRequired} />}
        </Field>
        <div className="actions">
          <button type="button" onClick={onClose}>Cancelar</button>
          <button className="primary" disabled={change.isPending}>{label}</button>
        </div>
      </form>
    </Dialog>
  );
}

function CommentForm({ id }) {
  const refresh = useRefresh(id);
  const comment = useMutation({
    mutationFn: (body) => api(`/findings/${id}/comments`, { method: 'POST', body: { body } }),
    onSuccess: refresh,
  });
  const onSubmit = (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    comment.mutate(new FormData(form).get('body'), { onSuccess: () => form.reset() });
  };
  return (
    <form onSubmit={onSubmit} className="stack comment">
      <ErrorNotice error={comment.error} />
      <Field label="Agregar un comentario">{(p) => <textarea {...p} name="body" rows={3} maxLength={5000} required />}</Field>
      <div className="actions"><button disabled={comment.isPending}>Comentar</button></div>
    </form>
  );
}
