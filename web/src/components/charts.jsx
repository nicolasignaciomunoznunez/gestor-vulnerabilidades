import { useLayoutEffect, useRef, useState } from 'react';
import { Link } from 'react-router';
import { SEVERITY } from '../lib/labels.js';

export function SeverityBars({ data }) {
  const rows = data.filter((d) => d.severity !== 'none' || d.count > 0);
  const max = Math.max(1, ...rows.map((d) => d.count));
  return (
    <ul className="bars">
      {rows.map(({ severity, count, overdue }) => (
        <li key={severity}>
          <Link to={`/hallazgos?status=active&severity=${severity}`}>
            <span>{SEVERITY[severity]}</span>
            <span className="bar-track">
              <span className={`bar fill-${severity}`} style={{ width: `${(count / max) * 100}%` }} />
              <b>{count}</b>
            </span>
            <span className="bar-note">{overdue > 0 ? `${overdue} con plazo vencido` : 'Al día'}</span>
          </Link>
        </li>
      ))}
    </ul>
  );
}

const H = 200;
const PAD = { top: 12, right: 12, bottom: 26, left: 28 };
const SERIES = [['opened', 'Registrados'], ['closed', 'Cerrados']];
const weekLabel = (week) =>
  new Intl.DateTimeFormat('es-CL', { day: 'numeric', month: 'short', timeZone: 'UTC' }).format(new Date(week));

export function TrendChart({ data }) {
  const [active, setActive] = useState(null);
  const plot = useRef(null);
  const [W, setWidth] = useState(440);
  // El dibujo usa el ancho real: escalar el SVG achicaría también los textos.
  useLayoutEffect(() => {
    const observer = new ResizeObserver(([entry]) => setWidth(entry.contentRect.width));
    observer.observe(plot.current);
    return () => observer.disconnect();
  }, []);

  const step = Math.max(1, Math.ceil(Math.max(...data.flatMap((d) => [d.opened, d.closed])) / 4));
  const x = (i) => PAD.left + (i * (W - PAD.left - PAD.right)) / (data.length - 1);
  const y = (v) => H - PAD.bottom - (v * (H - PAD.top - PAD.bottom)) / (step * 4);
  const point = active === null ? null : data[active];

  const onPointerMove = (event) => {
    const box = event.currentTarget.getBoundingClientRect();
    const ratio = (((event.clientX - box.left) / box.width) * W - PAD.left) / (W - PAD.left - PAD.right);
    setActive(Math.min(data.length - 1, Math.max(0, Math.round(ratio * (data.length - 1)))));
  };
  const onKeyDown = (event) => {
    const move = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
    if (!move) return;
    event.preventDefault();
    setActive((i) => Math.min(data.length - 1, Math.max(0, (i ?? data.length - 1) + move)));
  };

  return (
    <div className="trend">
      <div className="legend">
        {SERIES.map(([key, label]) => <span key={key}><i className={`key-${key}`} />{label}</span>)}
      </div>
      <div className="plot" ref={plot}>
        <svg
          width={W} height={H} role="img" tabIndex={0}
          aria-label="Hallazgos registrados y cerrados por semana. Los valores están en la tabla."
          onPointerMove={onPointerMove} onPointerLeave={() => setActive(null)}
          onKeyDown={onKeyDown} onBlur={() => setActive(null)}
        >
          {[0, 1, 2, 3, 4].map((n) => (
            <g key={n}>
              <line className="grid" x1={PAD.left} x2={W - PAD.right} y1={y(n * step)} y2={y(n * step)} />
              <text x={PAD.left - 8} y={y(n * step) + 4} textAnchor="end">{n * step}</text>
            </g>
          ))}
          {data.map((d, i) => (data.length - 1 - i) % 3 === 0 && (
            <text key={d.week} x={x(i)} y={H - 6} textAnchor={i === data.length - 1 ? 'end' : 'middle'}>{weekLabel(d.week)}</text>
          ))}
          {point && <line className="crosshair" x1={x(active)} x2={x(active)} y1={PAD.top} y2={H - PAD.bottom} />}
          {SERIES.map(([key]) => (
            <g key={key} className={`series-${key}`}>
              <polyline points={data.map((d, i) => `${x(i)},${y(d[key])}`).join(' ')} />
              <circle r="4.5" cx={x(active ?? data.length - 1)} cy={y((point ?? data.at(-1))[key])} />
            </g>
          ))}
        </svg>
        {point && (
          <div className={`tooltip ${active > data.length / 2 ? 'left' : ''}`} style={{ insetInlineStart: `${(x(active) / W) * 100}%` }}>
            <span>Semana del {weekLabel(point.week)}</span>
            {SERIES.map(([key, label]) => <span key={key}><i className={`key-${key}`} /><b>{point[key]}</b> {label.toLowerCase()}</span>)}
          </div>
        )}
      </div>
      <details>
        <summary>Ver como tabla</summary>
        <table>
          <thead><tr><th>Semana del</th><th>Registrados</th><th>Cerrados</th></tr></thead>
          <tbody>{data.map((d) => <tr key={d.week}><td>{weekLabel(d.week)}</td><td>{d.opened}</td><td>{d.closed}</td></tr>)}</tbody>
        </table>
      </details>
    </div>
  );
}
