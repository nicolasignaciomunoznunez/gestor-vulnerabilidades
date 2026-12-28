/**
 * Calculadora CVSS v3.1 (métricas base).
 * Implementa las ecuaciones de la sección 7 de la especificación de FIRST:
 * https://www.first.org/cvss/v3.1/specification-document
 *
 * La usan la API (fuente de verdad del puntaje) y la web (vista previa).
 */

export const METRICS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  PR: { N: 0.85, L: 0.62, H: 0.27 },
  UI: { N: 0.85, R: 0.62 },
  S: { U: 'U', C: 'C' },
  C: { H: 0.56, L: 0.22, N: 0 },
  I: { H: 0.56, L: 0.22, N: 0 },
  A: { H: 0.56, L: 0.22, N: 0 },
};

// Con alcance cambiado, los privilegios requeridos pesan distinto (tabla 15).
const PR_SCOPE_CHANGED = { N: 0.85, L: 0.68, H: 0.5 };

const ORDER = Object.keys(METRICS);
const PREFIX = 'CVSS:3.1';

export class CvssError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CvssError';
  }
}

/** Convierte un vector en un objeto de métricas. Rechaza faltantes, repetidas y desconocidas. */
export function parseVector(vector) {
  if (typeof vector !== 'string') throw new CvssError('El vector debe ser texto');
  const [prefix, ...parts] = vector.trim().split('/');
  if (prefix !== PREFIX) throw new CvssError(`El vector debe comenzar con ${PREFIX}`);

  const metrics = {};
  for (const part of parts) {
    const [name, value, extra] = part.split(':');
    if (extra !== undefined || !Object.hasOwn(METRICS, name)) {
      throw new CvssError(`Métrica no reconocida: ${part}`);
    }
    if (!value || !Object.hasOwn(METRICS[name], value)) {
      throw new CvssError(`Valor no válido para ${name}`);
    }
    if (Object.hasOwn(metrics, name)) throw new CvssError(`Métrica repetida: ${name}`);
    metrics[name] = value;
  }
  for (const name of ORDER) {
    if (!Object.hasOwn(metrics, name)) throw new CvssError(`Falta la métrica ${name}`);
  }
  return metrics;
}

/** Vector en el orden canónico de la especificación. */
export function formatVector(metrics) {
  return [PREFIX, ...ORDER.map((name) => `${name}:${metrics[name]}`)].join('/');
}

/**
 * Redondeo hacia arriba a un decimal, con la aritmética entera del apéndice A.
 * Math.ceil(x * 10) / 10 falla por errores de coma flotante en algunos vectores.
 */
function roundUp(value) {
  const scaled = Math.round(value * 100_000);
  return scaled % 10_000 === 0
    ? scaled / 100_000
    : (Math.floor(scaled / 10_000) + 1) / 10;
}

export function severityFromScore(score) {
  if (score === 0) return 'none';
  if (score < 4) return 'low';
  if (score < 7) return 'medium';
  if (score < 9) return 'high';
  return 'critical';
}

/** Puntaje base y severidad de un vector o de un objeto de métricas. */
export function calculate(input) {
  const metrics = parseVector(typeof input === 'string' ? input : formatVector(input));
  const changed = metrics.S === 'C';
  const weight = (name) => METRICS[name][metrics[name]];

  const iss = 1 - (1 - weight('C')) * (1 - weight('I')) * (1 - weight('A'));
  const impact = changed
    ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    : 6.42 * iss;

  const privileges = changed ? PR_SCOPE_CHANGED[metrics.PR] : weight('PR');
  const exploitability = 8.22 * weight('AV') * weight('AC') * privileges * weight('UI');

  let score = 0;
  if (impact > 0) {
    const raw = changed ? 1.08 * (impact + exploitability) : impact + exploitability;
    score = roundUp(Math.min(raw, 10));
  }
  return { score, severity: severityFromScore(score), vector: formatVector(metrics), metrics };
}
