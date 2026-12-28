import { useMutation } from '@tanstack/react-query';
import { NavLink, Outlet } from 'react-router';
import { api } from '../lib/api.js';
import { ROLE } from '../lib/labels.js';
import { useCan, useSession } from '../lib/session.jsx';

export function Layout() {
  const { user, setUser } = useSession();
  const can = useCan();
  const logout = useMutation({
    mutationFn: () => api('/auth/logout', { method: 'POST' }),
    onSuccess: () => setUser(null),
  });
  const links = [
    ['/', 'Resumen', true],
    ['/hallazgos', 'Hallazgos', true],
    ['/activos', 'Activos', can.seeAssets],
    ['/auditoria', 'Auditoría', can.seeAudit],
    ['/ajustes', 'Ajustes', can.administer],
  ].filter(([, , visible]) => visible);

  return (
    <div className="shell">
      <a className="skip" href="#contenido">Saltar al contenido</a>
      <aside className="sidebar">
        <div className="brand"><img src="/icono.svg" alt="" width="28" height="28" /><span>Gestor de<br />vulnerabilidades</span></div>
        <nav aria-label="Principal">
          {links.map(([to, label]) => <NavLink key={to} to={to} end={to === '/'}>{label}</NavLink>)}
        </nav>
        <div className="account">
          <NavLink to="/contrasena" title="Cambiar contraseña"><strong>{user.name}</strong><span>{ROLE[user.role]}</span></NavLink>
          <button type="button" onClick={() => logout.mutate()} disabled={logout.isPending}>Salir</button>
        </div>
      </aside>
      <main id="contenido" tabIndex={-1}><Outlet /></main>
    </div>
  );
}
