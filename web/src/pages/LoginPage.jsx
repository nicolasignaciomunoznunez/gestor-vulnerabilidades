import { useMutation } from '@tanstack/react-query';
import { ErrorNotice, Field } from '../components/ui.jsx';
import { api } from '../lib/api.js';
import { useSession } from '../lib/session.jsx';

export function LoginPage() {
  const { setUser } = useSession();
  const login = useMutation({
    mutationFn: (body) => api('/auth/login', { method: 'POST', body }),
    onSuccess: ({ user }) => setUser(user),
  });
  const onSubmit = (event) => {
    event.preventDefault();
    login.mutate(Object.fromEntries(new FormData(event.currentTarget)));
  };
  return (
    <main className="gate">
      <form onSubmit={onSubmit}>
        <img src="/icono.svg" alt="" width="44" height="44" />
        <h1>Gestor de vulnerabilidades</h1>
        <ErrorNotice error={login.error} />
        <Field label="Correo">{(p) => <input {...p} name="email" type="email" autoComplete="username" required autoFocus />}</Field>
        <Field label="Contraseña">{(p) => <input {...p} name="password" type="password" autoComplete="current-password" required />}</Field>
        <button className="primary" disabled={login.isPending}>Iniciar sesión</button>
      </form>
    </main>
  );
}
