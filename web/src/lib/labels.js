export const SEVERITY = { critical: 'Crítica', high: 'Alta', medium: 'Media', low: 'Baja', none: 'Ninguna' };
export const STATUS = {
  open: 'Abierto',
  in_progress: 'En curso',
  fixed: 'Por verificar',
  dismissal_review: 'Descarte por aprobar',
  closed: 'Cerrado',
  risk_accepted: 'Riesgo aceptado',
  false_positive: 'Falso positivo',
};
export const ROLE = { admin: 'Administración', analyst: 'Análisis', developer: 'Desarrollo', auditor: 'Auditoría' };
export const ASSET_TYPE = {
  web: 'Sitio web', api: 'API', mobile: 'App móvil', server: 'Servidor',
  database: 'Base de datos', network: 'Red', other: 'Otro',
};
export const ENVIRONMENT = { production: 'Producción', staging: 'Pruebas', development: 'Desarrollo' };

export const ACTION = {
  'auth.login': 'Inició sesión',
  'auth.login_failed': 'Falló un inicio de sesión',
  'auth.password_changed': 'Cambió su contraseña',
  'user.created': 'Creó una cuenta',
  'user.updated': 'Modificó una cuenta',
  'user.password_reset': 'Reinició una contraseña',
  'asset.created': 'Registró un activo',
  'asset.updated': 'Modificó un activo',
  'finding.created': 'Registró un hallazgo',
  'finding.updated': 'Editó un hallazgo',
  'finding.status_changed': 'Cambió un estado',
  'finding.severity_approved': 'Aprobó bajar una severidad',
  'finding.severity_rejected': 'Descartó bajar una severidad',
  'finding.commented': 'Comentó un hallazgo',
  'finding.imported': 'Importó hallazgos',
  'finding.exported': 'Exportó hallazgos',
  'sla.updated': 'Cambió los plazos',
  'demo.seeded': 'Cargó los datos de demostración',
};

/** Verbo de cada cambio de estado, según de dónde viene. */
export function transitionLabel(from, to) {
  if (from === 'fixed' && to === 'in_progress') return 'Rechazar corrección';
  if (from === 'dismissal_review' && to === 'in_progress') return 'Rechazar descarte';
  return {
    in_progress: 'Comenzar',
    fixed: 'Marcar como corregido',
    closed: 'Verificar y cerrar',
    risk_accepted: 'Aceptar riesgo',
    dismissal_review: 'Proponer como falso positivo',
    false_positive: 'Confirmar falso positivo',
    open: 'Reabrir',
  }[to];
}

const dateFormat = new Intl.DateTimeFormat('es-CL', { day: 'numeric', month: 'short', year: 'numeric' });
const dateTimeFormat = new Intl.DateTimeFormat('es-CL', { dateStyle: 'medium', timeStyle: 'short' });
export const formatDate = (value) => (value ? dateFormat.format(new Date(value)) : 'Sin plazo');
export const formatDateTime = (value) => dateTimeFormat.format(new Date(value));

/** Plazo en palabras: «vence en 3 días», «venció hace 2 días». */
export function formatDue(finding) {
  const until = finding.status === 'risk_accepted' ? finding.riskAcceptedUntil : finding.dueAt;
  if (!until || !['open', 'in_progress', 'dismissal_review', 'risk_accepted'].includes(finding.status)) return null;
  const ms = new Date(until) - Date.now();
  const days = Math.floor(Math.abs(ms) / 86_400_000);
  const amount = days === 0 ? 'menos de un día' : days === 1 ? '1 día' : `${days} días`;
  return ms < 0 ? `Venció hace ${amount}` : `Vence en ${amount}`;
}
