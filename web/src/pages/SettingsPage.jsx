import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Dialog, ErrorNotice, Field, Notice, Options, PageHeader, QueryView } from '../components/ui.jsx';
import { api } from '../lib/api.js';
import { ROLE, SEVERITY } from '../lib/labels.js';

export function SettingsPage() {
  return (
    <>
      <PageHeader title="Ajustes" />
      <Sla />
      <Users />
    </>
  );
}

function Sla() {
  const client = useQueryClient();
  const sla = useQuery({ queryKey: ['sla'], queryFn: () => api('/sla') });
  const save = useMutation({
    mutationFn: (body) => api('/sla', { method: 'PUT', body }),
    onSuccess: () => client.invalidateQueries({ queryKey: ['sla'] }),
  });
  const onSubmit = (event) => {
    event.preventDefault();
    save.mutate(Object.fromEntries([...new FormData(event.currentTarget)].map(([k, v]) => [k, Number(v)])));
  };
  return (
    <section>
      <h2>Plazos de corrección</h2>
      <p className="muted">Días para corregir según la severidad. Un cambio rige para hallazgos nuevos o reabiertos.</p>
      <QueryView query={sla}>
        {(data) => (
          <form onSubmit={onSubmit} className="sla">
            {['critical', 'high', 'medium', 'low'].map((s) => (
              <Field key={s} label={SEVERITY[s]}>{(p) => <input {...p} name={s} type="number" min={1} max={365} defaultValue={data.sla[s]} required />}</Field>
            ))}
            <button disabled={save.isPending}>Guardar plazos</button>
          </form>
        )}
      </QueryView>
      {save.isSuccess && <Notice tone="success">Plazos guardados.</Notice>}
      <ErrorNotice error={save.error} />
    </section>
  );
}

function Users() {
  const client = useQueryClient();
  const [editing, setEditing] = useState(null);
  const [secret, setSecret] = useState(null);
  const users = useQuery({ queryKey: ['users'], queryFn: () => api('/users') });
  const refresh = () => client.invalidateQueries({ queryKey: ['users'] });
  return (
    <section>
      <div className="section-header"><h2>Cuentas</h2><button type="button" className="primary" onClick={() => setEditing({})}>Crear cuenta</button></div>
      <QueryView query={users}>
        {({ items }) => (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Persona</th><th>Rol</th><th>Situación</th><th><span className="sr-only">Acciones</span></th></tr></thead>
              <tbody>
                {items.map((u) => (
                  <tr key={u.id}>
                    <td className="cell-title">{u.name}<small>{u.email}</small></td><td>{ROLE[u.role]}</td>
                    <td>{!u.active ? 'Desactivada' : u.limited ? 'Limitada por muchos intentos fallidos' : u.mustChangePassword ? 'Con contraseña temporal' : 'Activa'}</td>
                    <td className="num"><button type="button" className="quiet" aria-label={`Editar ${u.name}`} onClick={() => setEditing(u)}>Editar</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </QueryView>
      {editing && <UserDialog user={editing} onClose={() => setEditing(null)} onSaved={refresh} onSecret={setSecret} />}
      {secret && (
        <Dialog title="Contraseña temporal" onClose={() => setSecret(null)}>
          <p>Entrégala a {secret.name} por un canal seguro. No se volverá a mostrar.</p>
          <p className="secret"><code>{secret.password}</code></p>
          <div className="actions"><button type="button" className="primary" onClick={() => setSecret(null)}>Entendido</button></div>
        </Dialog>
      )}
    </section>
  );
}

function UserDialog({ user, onClose, onSaved, onSecret }) {
  const isNew = !user.id;
  const done = (name) => (result) => {
    onSaved();
    onClose();
    if (result.temporaryPassword) onSecret({ name, password: result.temporaryPassword });
  };
  const save = useMutation({
    mutationFn: (body) => api(isNew ? '/users' : `/users/${user.id}`, { method: isNew ? 'POST' : 'PATCH', body }),
  });
  const reset = useMutation({ mutationFn: () => api(`/users/${user.id}/reset-password`, { method: 'POST' }) });
  const onSubmit = (event) => {
    event.preventDefault();
    const { active, ...body } = Object.fromEntries(new FormData(event.currentTarget));
    save.mutate(isNew ? body : { ...body, active: active === 'on' }, { onSuccess: done(body.name) });
  };
  return (
    <Dialog title={isNew ? 'Crear cuenta' : 'Editar cuenta'} onClose={onClose}>
      <form className="stack" onSubmit={onSubmit}>
        <Field label="Nombre">{(p) => <input {...p} name="name" defaultValue={user.name} minLength={2} maxLength={120} required />}</Field>
        {isNew && <Field label="Correo">{(p) => <input {...p} name="email" type="email" required />}</Field>}
        <Field label="Rol">{(p) => <select {...p} name="role" defaultValue={user.role ?? 'developer'}><Options labels={ROLE} /></select>}</Field>
        {!isNew && <label className="check"><input type="checkbox" name="active" defaultChecked={user.active} /> Cuenta activa</label>}
        <ErrorNotice error={save.error ?? reset.error} />
        <div className="actions">
          {!isNew && <button type="button" className="quiet start" disabled={reset.isPending} onClick={() => reset.mutate(undefined, { onSuccess: done(user.name) })}>Reiniciar contraseña</button>}
          <button type="button" onClick={onClose}>Cancelar</button>
          <button className="primary" disabled={save.isPending}>{isNew ? 'Crear cuenta' : 'Guardar cambios'}</button>
        </div>
      </form>
    </Dialog>
  );
}
