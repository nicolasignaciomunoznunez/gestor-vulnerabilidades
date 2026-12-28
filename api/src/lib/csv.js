/**
 * CSV seguro para planillas: una celda que empieza con = + - @ se ejecuta como fórmula, así que se
 * antepone un apóstrofo (OWASP, CSV Injection). También se hace después de cada posible separador:
 * una planilla configurada con punto y coma parte el texto ahí y deja el resto al inicio de otra celda.
 */
const FORMULA_START = /(^|[;,|\t\r\n])([\s"]*)(?=[=+\-@])/g;

export function toCsv(columns, rows) {
  const cell = (value) => {
    const text =
      value instanceof Date ? value.toISOString()
      : typeof value === 'string' ? value.replace(FORMULA_START, "$1$2'")
      : String(value ?? '');
    return `"${text.replaceAll('"', '""')}"`;
  };
  const lines = [columns.map(([, label]) => cell(label)), ...rows.map((r) => columns.map(([key]) => cell(r[key])))];
  // El BOM hace que Excel reconozca UTF-8.
  return `\uFEFF${lines.map((l) => l.join(',')).join('\r\n')}\r\n`;
}
