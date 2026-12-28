import { describe, expect, it } from 'vitest';
import { calculate, CvssError, METRICS, parseVector, severityFromScore } from '../src/index.js';

describe('calculate', () => {
  // Vectores de vulnerabilidades conocidas, con el puntaje publicado en NVD o en los ejemplos de FIRST.
  it.each([
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10.0, 'critical'], // Log4Shell
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8, 'critical'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 7.5, 'high'], // Heartbleed
    ['CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', 8.1, 'high'],
    ['CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 7.8, 'high'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1, 'medium'], // XSS reflejado
    ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N', 6.4, 'medium'],
    ['CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N', 3.1, 'low'],
    ['CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N', 0, 'none'],
  ])('%s → %s', (vector, score, severity) => {
    expect(calculate(vector)).toMatchObject({ score, severity });
  });

  it('mantiene los 2.592 vectores posibles entre 0 y 10, con un decimal', () => {
    const combos = Object.entries(METRICS).reduce(
      (acc, [name, values]) =>
        acc.flatMap((m) => Object.keys(values).map((v) => ({ ...m, [name]: v }))),
      [{}],
    );
    expect(combos).toHaveLength(2592);
    for (const metrics of combos) {
      const { score } = calculate(metrics);
      expect(score).toBeGreaterThanOrEqual(0);
      expect(score).toBeLessThanOrEqual(10);
      expect(score).toBe(Number(score.toFixed(1)));
    }
  });

  it('normaliza el orden de las métricas', () => {
    expect(calculate('CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N').vector).toBe(
      'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    );
  });
});

describe('parseVector', () => {
  it.each([
    ['otra versión', 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'],
    ['métrica faltante', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H'],
    ['métrica repetida', 'CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'],
    ['valor desconocido', 'CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'],
    ['propiedad heredada', 'CVSS:3.1/constructor:name/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'],
    ['vacío', ''],
    ['no texto', null],
  ])('rechaza %s', (_name, vector) => {
    expect(() => parseVector(vector)).toThrow(CvssError);
  });
});

it('respeta los límites de cada severidad', () => {
  expect([0, 0.1, 3.9, 4, 6.9, 7, 8.9, 9, 10].map(severityFromScore)).toEqual([
    'none', 'low', 'low', 'medium', 'medium', 'high', 'high', 'critical', 'critical',
  ]);
});
