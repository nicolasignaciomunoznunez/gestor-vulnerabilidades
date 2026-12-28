import { useEffect, useId, useRef } from 'react';
import { SEVERITY, STATUS } from '../lib/labels.js';

/** El puntaje y la palabra acompañan siempre al color, para no depender de distinguirlo. */
export function Severity({ severity, score }) {
  return (
    <span className={`severity severity-${severity}`}>
      {score !== undefined && <b>{score.toFixed(1)}</b>}
      <span>{SEVERITY[severity]}</span>
    </span>
  );
}

export const Status = ({ status }) => <span className={`status status-${status}`}>{STATUS[status]}</span>;

export const Notice = ({ tone = 'info', children }) => (
  <div className={`notice notice-${tone}`} role={tone === 'error' ? 'alert' : 'status'}>{children}</div>
);

/** Mensaje de un error de la API, con el detalle por campo cuando lo trae. */
export function ErrorNotice({ error }) {
  if (!error) return null;
  return (
    <Notice tone="error">
      {error.message}
      {error.details?.length > 0 && (
        <ul>{error.details.map((d, i) => <li key={i}>{d.message}</li>)}</ul>
      )}
    </Notice>
  );
}

export function Field({ label, hint, children }) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children({ id, 'aria-describedby': hint ? `${id}-hint` : undefined })}
      {hint && <small id={`${id}-hint`}>{hint}</small>}
    </div>
  );
}

export const Options = ({ labels }) =>
  Object.entries(labels).map(([value, label]) => <option key={value} value={value}>{label}</option>);

/** Muestra carga y error de una consulta; el contenido solo se dibuja con datos. */
export function QueryView({ query, children }) {
  if (query.data) return children(query.data);
  if (query.error) return <ErrorNotice error={query.error} />;
  return <p className="loading" role="status">Cargando…</p>;
}

export function PageHeader({ title, children }) {
  useEffect(() => { document.title = `${title} · Gestor de vulnerabilidades`; }, [title]);
  return (
    <header className="page-header">
      <h1>{title}</h1>
      {children && <div className="actions">{children}</div>}
    </header>
  );
}

export function Pager({ page, pageSize, total, onChange }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  if (pages === 1) return null;
  return (
    <nav className="pager" aria-label="Páginas">
      <button type="button" disabled={page <= 1} onClick={() => onChange(page - 1)}>Anterior</button>
      <span>Página {page} de {pages}</span>
      <button type="button" disabled={page >= pages} onClick={() => onChange(page + 1)}>Siguiente</button>
    </nav>
  );
}

/** Usa <dialog>, que ya resuelve el foco, la tecla Escape y el fondo inactivo. */
export function Dialog({ title, onClose, children }) {
  const ref = useRef(null);
  const titleId = useId();
  useEffect(() => { if (!ref.current.open) ref.current.showModal(); }, []);
  return (
    <dialog ref={ref} aria-labelledby={titleId} onClose={onClose}>
      <h2 id={titleId}>{title}</h2>
      {children}
    </dialog>
  );
}
