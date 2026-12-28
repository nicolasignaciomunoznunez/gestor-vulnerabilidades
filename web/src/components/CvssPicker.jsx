import { calculate } from '@gv/cvss';
import { Severity } from './ui.jsx';

const GROUPS = [
  ['AV', 'Vector de ataque', { N: 'Red', A: 'Red adyacente', L: 'Local', P: 'Físico' }],
  ['AC', 'Complejidad', { L: 'Baja', H: 'Alta' }],
  ['PR', 'Privilegios requeridos', { N: 'Ninguno', L: 'Bajos', H: 'Altos' }],
  ['UI', 'Interacción del usuario', { N: 'No requiere', R: 'Requiere' }],
  ['S', 'Alcance', { U: 'Sin cambio', C: 'Cambia' }],
  ['C', 'Confidencialidad', { N: 'Nada', L: 'Parcial', H: 'Total' }],
  ['I', 'Integridad', { N: 'Nada', L: 'Parcial', H: 'Total' }],
  ['A', 'Disponibilidad', { N: 'Nada', L: 'Parcial', H: 'Total' }],
];

export function CvssPicker({ vector, current, onChange }) {
  const { score, severity, metrics } = calculate(vector);
  return (
    <fieldset className="cvss">
      <legend>Severidad (CVSS 3.1)</legend>
      <div className="cvss-result" aria-live="polite">
        <Severity severity={severity} score={score} />
        <code>{vector}</code>
      </div>
      {current !== undefined && score < current && (
        <p className="cvss-warning">Bajar el puntaje ({current.toFixed(1)}) necesita la aprobación de otra persona. El resto de los cambios se guarda de inmediato.</p>
      )}
      <div className="cvss-groups">
        {GROUPS.map(([name, label, options]) => (
          <div key={name} role="radiogroup" aria-label={label} className="choice">
            <span>{label}</span>
            <div>
              {Object.entries(options).map(([value, text]) => (
                <label key={value}>
                  <input
                    type="radio"
                    name={`cvss-${name}`}
                    checked={metrics[name] === value}
                    onChange={() => onChange(calculate({ ...metrics, [name]: value }).vector)}
                  />
                  <span>{text}</span>
                </label>
              ))}
            </div>
          </div>
        ))}
      </div>
    </fieldset>
  );
}
