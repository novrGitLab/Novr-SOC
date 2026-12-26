'use client';

// Analytics building blocks that extend charts.tsx (the one charting stack: recharts + the --vz-* tokens).
// Every component draws only the values it is given, states its unit, and carries a text equivalent.
import { useState, type ReactNode } from 'react';
import Link from 'next/link';
import { TimeChart, Legend, type Series } from './charts';
import { nf } from './kit';

/** Severity colours are fixed across the product: critical red, high orange, medium amber, low blue, informational neutral. */
export const SEVERITY_TOKEN = { critical: '--vz-sev-critical', high: '--vz-sev-high', medium: '--vz-sev-medium', low: '--vz-sev-low', info: '--vz-sev-info' } as const;

/** A trend chart whose series can be switched on and off (legend chips are the controls). */
export function ToggleTimeChart({ data, series, kind, label, unit, yLabel, height = 240, stacked = true }: {
    data: Record<string, unknown>[]; series: Series[]; kind: 'area' | 'bar' | 'line'; label: string; unit?: string; yLabel?: string; height?: number; stacked?: boolean;
}) {
    const [off, setOff] = useState<string[]>([]);
    const shown = series.filter((s) => !off.includes(s.key));
    return (
        <div>
            <div className="flex flex-wrap gap-1.5 mb-2" role="group" aria-label={`Series of ${label}`}>
                {series.map((s) => {
                    const hidden = off.includes(s.key);
                    return (
                        <button key={s.key} type="button" aria-pressed={!hidden} onClick={() => setOff(hidden ? off.filter((k) => k !== s.key) : [...off, s.key])}
                            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] ${hidden ? 'border-border text-foreground-muted line-through' : 'border-border text-foreground bg-card-muted'}`}>
                            <span className="h-2 w-2 rounded-full" style={{ background: hidden ? 'var(--vz-neutral)' : `var(${s.token})` }} />{s.label}
                        </button>
                    );
                })}
            </div>
            {shown.length === 0 ? <p className="text-xs text-foreground-muted py-6 text-center">Every series is hidden.</p>
                : <TimeChart data={data} series={shown} kind={kind} label={label} unit={unit} yLabel={yLabel} height={height} stacked={stacked} />}
            <Legend series={shown} data={data} />
        </div>
    );
}

/** A previous-period comparison: the current value, the previous one, and the change. A rise is not always bad, so `goodWhen` says which way is good. */
export function MetricDelta({ label, value, previous, unit = '', goodWhen = 'down', href }: {
    label: string; value: number | null | undefined; previous?: number | null; unit?: string; goodWhen?: 'up' | 'down'; href?: string;
}) {
    const has = value !== null && value !== undefined;
    const hasPrev = previous !== null && previous !== undefined && has;
    const diff = hasPrev ? (value as number) - (previous as number) : 0;
    const pct = hasPrev && previous ? Math.round((diff / (previous as number)) * 100) : null;
    const good = diff === 0 ? null : (diff < 0) === (goodWhen === 'down');
    const body = (
        <>
            <p className="text-[11px] uppercase tracking-wider text-foreground-muted">{label}</p>
            <p className="text-2xl font-semibold tabular-nums">{has ? `${nf.format(value as number)}${unit}` : '—'}</p>
            <p className={`text-[11px] ${good === null ? 'text-foreground-muted' : good ? 'text-green' : 'text-red'}`}>
                {!hasPrev ? 'No previous period to compare' : diff === 0 ? 'No change from the previous period'
                    : `${diff > 0 ? '+' : ''}${nf.format(diff)}${unit}${pct !== null ? ` (${pct > 0 ? '+' : ''}${pct}%)` : ''} vs previous period`}
            </p>
        </>
    );
    const cls = 'block bg-card border border-border rounded-2xl p-4';
    return href ? <Link href={href} className={`${cls} hover:border-purple/40`}>{body}</Link> : <div className={cls}>{body}</div>;
}

/** A semicircle gauge. Used only where a target exists: the target is drawn and named, and values below it read as short of target. */
export function SLAGauge({ label, percent, target, caption }: { label: string; percent: number | null; target?: number; caption?: ReactNode }) {
    const r = 70; const c = Math.PI * r;
    const p = percent === null ? 0 : Math.max(0, Math.min(100, percent));
    const ang = (v: number) => Math.PI - (v / 100) * Math.PI;
    const pt = (v: number, rad: number) => `${90 + rad * Math.cos(ang(v))},${90 - rad * Math.sin(ang(v))}`;
    const ok = percent !== null && (target === undefined || percent >= target);
    return (
        <figure className="flex flex-col items-center" aria-label={`${label}: ${percent === null ? 'no data' : `${percent} percent`}${target !== undefined ? `, target ${target} percent` : ''}`}>
            <svg viewBox="0 0 180 104" className="w-full max-w-[220px]" role="img" aria-hidden>
                <path d={`M 20 90 A ${r} ${r} 0 0 1 160 90`} fill="none" stroke="var(--vz-grid)" strokeWidth="14" strokeLinecap="round" />
                {percent !== null && <path d={`M 20 90 A ${r} ${r} 0 0 1 160 90`} fill="none" stroke={ok ? 'var(--vz-good)' : 'var(--vz-serious)'} strokeWidth="14" strokeLinecap="round"
                    strokeDasharray={`${(p / 100) * c} ${c}`} />}
                {target !== undefined && <line x1={pt(target, r - 12).split(',')[0]} y1={pt(target, r - 12).split(',')[1]} x2={pt(target, r + 12).split(',')[0]} y2={pt(target, r + 12).split(',')[1]} stroke="var(--foreground-muted)" strokeWidth="2" />}
                <text x="90" y="86" textAnchor="middle" className="fill-current text-foreground" style={{ fontSize: 24, fontWeight: 600 }}>{percent === null ? '—' : `${percent}%`}</text>
            </svg>
            <figcaption className="text-xs text-foreground-muted text-center">{label}{target !== undefined && ` · target ${target}%`}{caption && <span className="block">{caption}</span>}</figcaption>
        </figure>
    );
}

/** A heatmap of rows by columns. Intensity is the share of the largest cell; each cell shows its exact value, so colour is never the only carrier. */
export function Heatmap({ rows, cols, cells, label, token = '--vz-sev-high', hrefFor }: {
    rows: { key: string; label: string }[]; cols: { key: string; label: string }[]; cells: Record<string, Record<string, number>>; label: string; token?: string;
    hrefFor?: (row: string, col: string) => string | undefined;
}) {
    const max = Math.max(1, ...rows.flatMap((r) => cols.map((c) => cells[r.key]?.[c.key] ?? 0)));
    return (
        <div className="overflow-x-auto">
            <table className="w-full text-xs border-separate border-spacing-1" aria-label={label}>
                <thead><tr><th className="w-24" />{cols.map((c) => <th key={c.key} scope="col" className="text-[11px] font-semibold text-foreground-muted px-2 pb-1">{c.label}</th>)}</tr></thead>
                <tbody>
                    {rows.map((r) => (
                        <tr key={r.key}>
                            <th scope="row" className="text-left text-[11px] font-semibold text-foreground-muted pr-2">{r.label}</th>
                            {cols.map((c) => {
                                const v = cells[r.key]?.[c.key] ?? 0;
                                const href = v > 0 ? hrefFor?.(r.key, c.key) : undefined;
                                const inner = <span className="block rounded-md px-2 py-2 text-center tabular-nums font-semibold" style={{ background: v ? `color-mix(in srgb, var(${token}) ${Math.max(12, Math.round((v / max) * 85))}%, transparent)` : 'var(--card-muted, transparent)' }}>{nf.format(v)}</span>;
                                return <td key={c.key} className="p-0">{href ? <Link href={href} title={`${r.label}, ${c.label}: ${v}`}>{inner}</Link> : <span title={`${r.label}, ${c.label}: ${v}`}>{inner}</span>}</td>;
                            })}
                        </tr>
                    ))}
                </tbody>
            </table>
        </div>
    );
}

/** Coverage of a population: how many of the total are covered, and the share. The unassessed remainder is shown, never counted as covered. */
export function CoverageBar({ label, covered, total, href }: { label: string; covered: number; total: number; href?: string }) {
    const pct = total > 0 ? Math.round((covered / total) * 100) : null;
    const inner = (
        <>
            <div className="flex items-center justify-between text-xs mb-1"><span className="truncate">{label}</span>
                <span className="tabular-nums font-semibold">{pct === null ? 'no population' : `${nf.format(covered)} of ${nf.format(total)} · ${pct}%`}</span></div>
            <span className="block h-2 w-full rounded-full bg-card-muted overflow-hidden"><span className="block h-full rounded-full" style={{ width: `${pct ?? 0}%`, background: 'var(--vz-prog-3)' }} /></span>
        </>
    );
    return href ? <Link href={href} className="block hover:bg-card-muted/60 rounded-md -mx-1.5 px-1.5 py-1">{inner}</Link> : <div className="py-1">{inner}</div>;
}

/** A responsive grid for chart cards, with an optional wide first item. */
export function ChartGrid({ children, cols = 3 }: { children: ReactNode; cols?: 2 | 3 }) {
    return <div className={`grid grid-cols-1 ${cols === 3 ? 'lg:grid-cols-3' : 'lg:grid-cols-2'} gap-4`}>{children}</div>;
}
