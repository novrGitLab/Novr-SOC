'use client';

// The shared detail overlay for one record of any module (endpoint, asset, case, SOAR run, indicator): the module gives
// a loader, a title and the named sections to show; values are rendered by one formatter (dates, counts, nested records,
// lists; never "[object Object]", never a raw null). The record's own page remains one click away.
import { useCallback, type ReactNode } from 'react';
import { DetailOverlay } from './kit';
import { useResource } from '@/foundation/ui/useResource';
import { useSession } from '@/foundation/session/SessionProvider';

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/;
export const humanize = (k: string) => k.replace(/_/g, ' ');

/** Any value as readable text. */
export function Value({ v, depth = 0 }: { v: unknown; depth?: number }) {
    if (v === null || v === undefined || v === '') return <span className="text-foreground-muted">—</span>;
    if (typeof v === 'boolean') return <strong>{v ? 'yes' : 'no'}</strong>;
    if (typeof v === 'number') return <strong className="tabular-nums">{v.toLocaleString('en-GB')}</strong>;
    if (typeof v === 'string') return ISO.test(v) && !Number.isNaN(Date.parse(v))
        ? <strong>{new Date(v).toLocaleString('en-GB')}</strong> : <strong className="wrap-any">{v}</strong>;
    if (Array.isArray(v)) {
        if (!v.length) return <span className="text-foreground-muted">none</span>;
        if (v.every((x) => x === null || typeof x !== 'object')) return <span className="wrap-any">{v.map((x) => (x === null ? '—' : String(x))).join(', ')}</span>;
        return <ul className="space-y-1">{v.slice(0, 50).map((x, n) => <li key={n} className="rounded-lg border border-border px-2 py-1"><Value v={x} depth={depth + 1} /></li>)}
            {v.length > 50 && <li className="text-foreground-muted text-xs">… {v.length - 50} more</li>}</ul>;
    }
    if (typeof v === 'object') {
        const e = Object.entries(v as Record<string, unknown>);
        if (!e.length) return <span className="text-foreground-muted">—</span>;
        if (depth >= 3) return <span className="text-foreground-muted">(nested detail)</span>;
        return <span className="flex flex-wrap gap-x-3 gap-y-0.5">{e.map(([k, x]) => <span key={k} className="min-w-0"><span className="text-foreground-muted">{humanize(k)}:</span> <Value v={x} depth={depth + 1} /></span>)}</span>;
    }
    return <span>{String(v)}</span>;
}

/** Labelled rows of an object's fields (only `keys`, when given). */
export function Facts({ data, keys }: { data: Record<string, unknown>; keys?: string[] }) {
    const entries = (keys ?? Object.keys(data)).filter((k) => k in data).map((k) => [k, data[k]] as const);
    if (!entries.length) return null;
    return (
        <dl className="grid grid-cols-[minmax(7rem,12rem)_minmax(0,1fr)] gap-y-1.5 text-sm">
            {entries.map(([k, v]) => <div key={k} className="contents"><dt className="text-foreground-muted">{humanize(k)}</dt><dd className="min-w-0 wrap-any"><Value v={v} /></dd></div>)}
        </dl>
    );
}

export type Section<T> = { title: string; render: (d: T) => ReactNode };

export function RecordOverlay<T>({ fetch, id, title, subtitle, sections, fullPage, onClose, testid }: {
    fetch: (orgId: string | null, id: string) => Promise<T>; id: string; title: (d: T) => ReactNode; subtitle?: (d: T) => ReactNode;
    sections: Section<T>[]; fullPage?: string; onClose: () => void; testid?: string;
}) {
    const { orgId } = useSession();
    const r = useResource(useCallback(() => fetch(orgId, id), [fetch, orgId, id]));
    const d = r.data;
    return (
        <DetailOverlay open onClose={onClose} testid={testid} fullPage={fullPage} title={d ? title(d) : 'Loading…'} subtitle={d && subtitle ? subtitle(d) : undefined}>
            {r.error ? <p role="alert" className="text-sm text-foreground-muted">This record could not be loaded, or it is not part of the active organization.</p> : null}
            {d && sections.map((s) => <section key={s.title}><h3 className="text-sm font-bold mb-1.5">{s.title}</h3>{s.render(d)}</section>)}
        </DetailOverlay>
    );
}
