import { Navigate, Route, Routes } from 'react-router';
import { Layout } from './components/Layout.jsx';
import { useCan, useSession } from './lib/session.jsx';
import { AssetsPage } from './pages/AssetsPage.jsx';
import { AuditPage } from './pages/AuditPage.jsx';
import { DashboardPage } from './pages/DashboardPage.jsx';
import { FindingFormPage } from './pages/FindingFormPage.jsx';
import { FindingPage } from './pages/FindingPage.jsx';
import { FindingsPage } from './pages/FindingsPage.jsx';
import { ImportPage } from './pages/ImportPage.jsx';
import { LoginPage } from './pages/LoginPage.jsx';
import { PasswordPage } from './pages/PasswordPage.jsx';
import { SettingsPage } from './pages/SettingsPage.jsx';

export function App() {
  const { user } = useSession();
  if (!user) return <LoginPage />;
  if (user.mustChangePassword) return <PasswordPage forced />;
  return <PrivateRoutes />;
}

function PrivateRoutes() {
  const can = useCan();
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<DashboardPage />} />
        <Route path="hallazgos" element={<FindingsPage />} />
        {can.write && <Route path="hallazgos/nuevo" element={<FindingFormPage />} />}
        {can.write && <Route path="hallazgos/importar" element={<ImportPage />} />}
        {can.write && <Route path="hallazgos/:id/editar" element={<FindingFormPage />} />}
        <Route path="hallazgos/:id" element={<FindingPage />} />
        {can.seeAssets && <Route path="activos" element={<AssetsPage />} />}
        {can.seeAudit && <Route path="auditoria" element={<AuditPage />} />}
        {can.administer && <Route path="ajustes" element={<SettingsPage />} />}
        <Route path="contrasena" element={<PasswordPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
