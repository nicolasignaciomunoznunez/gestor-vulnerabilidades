import { calculate } from '@gv/cvss';
import { z } from 'zod';

/** Solo se valida lo que se usa: el reporte trae más campos y puede sumar otros. */
const advisory = z.object({
  source: z.union([z.number(), z.string()]),
  name: z.string().max(214),
  title: z.string(),
  url: z.string().max(500).default(''),
  range: z.string().default(''),
  cwe: z.array(z.string()).default([]),
  cvss: z.object({ vectorString: z.string().nullable() }).partial().default({}),
});

export const npmAuditSchema = z.object({
  auditReportVersion: z.literal(2),
  vulnerabilities: z.record(
    z.string(),
    // Los textos dentro de `via` son dependencias afectadas de rebote, no avisos.
    z.object({ via: z.array(z.union([z.string(), advisory])) }),
  ),
});

/** Convierte un reporte de `npm audit --json` en hallazgos; aparta los avisos sin CVSS 3.1. */
export function parseNpmAudit(report) {
  const seen = new Set();
  const findings = [];
  const skipped = [];
  for (const { via } of Object.values(report.vulnerabilities)) {
    for (const item of via) {
      if (typeof item === 'string') continue;
      const id = item.url.match(/GHSA(-[0-9a-z]{4}){3}/)?.[0] ?? `npm-${item.source}`;
      const externalRef = `${id}:${item.name}`.slice(0, 100);
      if (seen.has(externalRef)) continue;
      seen.add(externalRef);

      let cvss;
      try {
        cvss = calculate(item.cvss.vectorString);
      } catch {
        skipped.push({ ref: id, title: item.title.slice(0, 200), reason: 'Sin un vector CVSS 3.1 válido' });
        continue;
      }
      findings.push({
        externalRef,
        title: `${item.name}: ${item.title}`.slice(0, 200),
        description: `Dependencia afectada: ${item.name} ${item.range}\nAviso: ${item.url}`.slice(0, 10_000),
        remediation: `Actualizar ${item.name} a una versión fuera del rango ${item.range}`.slice(0, 10_000),
        cwe: item.cwe.find((c) => /^CWE-\d{1,5}$/.test(c)) ?? null,
        cvss,
      });
    }
  }
  return { findings, skipped };
}
