import { conflict, forbidden, badRequest } from './errors.js';

export const STATUSES = [
  'open', 'in_progress', 'fixed', 'dismissal_review', 'closed', 'risk_accepted', 'false_positive',
];
export const EDITABLE = ['open', 'in_progress'];

/** Estados que esperan la revisión de una segunda persona; se recuerda quién los envió. */
export const IN_REVIEW = ['fixed', 'dismissal_review'];

const ALL = ['admin', 'analyst', 'developer'];
const REVIEWERS = ['admin', 'analyst'];

/**
 * Transiciones permitidas y quién puede hacerlas.
 * note: exige una justificación. fourEyes: no puede hacerla quien envió el hallazgo a revisión.
 *
 * Sacar un hallazgo de pendientes necesita dos personas, sea por corregido o por falso positivo.
 * Aceptar el riesgo lo decide administración sola, y por eso siempre caduca.
 */
const TRANSITIONS = {
  open: {
    in_progress: { roles: ALL },
    dismissal_review: { roles: REVIEWERS, note: true },
    risk_accepted: { roles: ['admin'], note: true },
  },
  in_progress: {
    fixed: { roles: ALL, note: true },
    dismissal_review: { roles: REVIEWERS, note: true },
    risk_accepted: { roles: ['admin'], note: true },
  },
  fixed: {
    closed: { roles: REVIEWERS, fourEyes: true },
    in_progress: { roles: REVIEWERS, note: true },
  },
  dismissal_review: {
    false_positive: { roles: REVIEWERS, fourEyes: true },
    in_progress: { roles: REVIEWERS, note: true },
  },
  closed: { open: { roles: REVIEWERS, note: true } },
  risk_accepted: { open: { roles: REVIEWERS, note: true } },
  false_positive: { open: { roles: REVIEWERS, note: true } },
};

/** Transiciones que el usuario puede ejecutar ahora; la web las usa para mostrar los botones. */
export function availableTransitions(finding, user) {
  return Object.entries(TRANSITIONS[finding.status])
    .filter(([, rule]) => rule.roles.includes(user.role))
    .filter(([, rule]) => !(rule.fourEyes && finding.submittedBy === user.id))
    .map(([to, rule]) => ({ to, noteRequired: Boolean(rule.note) }));
}

export function assertTransition(finding, to, user, { note, acceptedUntil }) {
  const rule = TRANSITIONS[finding.status][to];
  if (!rule) throw conflict('El hallazgo no puede pasar a ese estado', 'invalid_transition');
  if (!rule.roles.includes(user.role)) throw forbidden();
  if (rule.fourEyes && finding.submittedBy === user.id) {
    throw forbidden('Quien lo envió a revisión no puede aprobarlo', 'four_eyes');
  }
  if (rule.note && !note) throw badRequest('Este cambio necesita una justificación');
  if (to === 'risk_accepted') {
    if (!acceptedUntil) throw badRequest('Indica hasta cuándo se acepta el riesgo');
    const days = (acceptedUntil - Date.now()) / 86_400_000;
    if (days <= 0 || days > 366) {
      throw badRequest('El riesgo se puede aceptar hasta por un año, desde hoy');
    }
  }
}
