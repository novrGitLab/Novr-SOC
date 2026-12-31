'use client';

// Shared shell of every CTI list tab: filters, the list states shown independently (loading, empty, stale, partial, failed),
// source health, mandatory attribution and cursor paging. The caller supplies the loader and the columns.
import { useCallback, useState } from 'react';
import type { LucideIcon } from 'lucide-react';
import { EmptyState, PageHeader, SearchBox, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import { ApiErrorState, LoadingState } from '@/foundation/ui/states';
import { selectCls } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { DataTable, fmt, type Column } from '@/foundation/ui/pilot';
import { useSession } from '@/foundation/session/SessionProvider';
import { SOURCE_NAME, SOURCE_TONE } from '../api';

type Meta = { total: number; next_cursor?: string | null; as_of: string; notices?: string[]; source_health: { key: string; title: string; state: string; last_success_at?: string | null }[] };

type Loader<R> = (orgId: string | null, q: { q?: string; cursor?: string; limit: number; severity?: string; vendor?: string }) => Promise<R>;

/** One query's results. Remounted (by key) whenever the organization or a filter changes, so a result never outlives its query. */
function Results<T, R extends Meta & { items: T[] }>({ title, load, q, severity, columns, rowKey, empty, testid }: {
    title: string; load: Loader<R>; q: string; severity: string; columns: Column<T>[]; rowKey: (r: T) => string; empty: string; testid: string;
}) {
    const { orgId } = useSession();
    const first = useResource(useCallback(() => load(orgId, { q: q || undefined, severity: severity || undefined, limit: 25 }), [load, orgId, q, severity]));
    const [more, setMore] = useState<R[]>([]);
    const [busy, setBusy] = useState(false);
    const [moreError, setMoreError] = useState<unknown>(null);
    const last = more.length ? more[more.length - 1] : first.data;
    const rows = first.data ? [...first.data.items, ...more.flatMap((m) => m.items)] : [];
    const loadMore = () => {
        if (!last?.next_cursor) return;
        setBusy(true);
        load(orgId, { q: q || undefined, severity: severity || undefined, cursor: last.next_cursor, limit: 25 })
            .then((r) => { setMore((m) => [...m, r]); setMoreError(null); }, (e: unknown) => setMoreError(e)).finally(() => setBusy(false));
    };
    const stale = first.data?.source_health.filter((s) => s.state === 'stale' || s.state === 'failed') ?? [];
    return (
        <>
            {first.data?.notices?.map((n) => <p key={n} className="text-xs text-foreground-muted" data-testid="cti-notice">{n}</p>)}
            {stale.length > 0 && (
                <Card><p className="text-xs" role="status" data-testid="cti-stale">
                    {stale.map((s) => `${SOURCE_NAME[s.key] ?? s.title} is ${s.state}${s.last_success_at ? ` (last success ${fmt(s.last_success_at)})` : ''}`).join('; ')}. Records below may be out of date.
                </p></Card>
            )}
            <Card>
                <SectionTitle title={title} hint={first.data ? `${first.data.total} record(s) · as of ${fmt(first.data.as_of)}` : undefined} />
                <div className="mt-3" data-testid={testid}>
                    {first.error ? <ApiErrorState error={first.error} onRetry={first.reload} />
                        : first.data === undefined ? <LoadingState label={`Loading ${title.toLowerCase()}`} />
                            : rows.length === 0 ? <EmptyState compact title={empty} />
                                : <DataTable rows={rows} rowKey={rowKey} caption={title} columns={columns} />}
                    {moreError ? <ApiErrorState error={moreError} onRetry={loadMore} /> : null}
                    {last?.next_cursor && <div className="mt-3"><button className={btn('secondary')} disabled={busy} onClick={loadMore}>Load more</button></div>}
                </div>
                {first.data && <div className="mt-3 flex flex-wrap gap-2" aria-label="Source health">
                    {first.data.source_health.filter((s) => s.state !== 'gated').map((s) => <StatusPill key={s.key} tone={SOURCE_TONE[s.state]} label={`${SOURCE_NAME[s.key] ?? s.title}: ${s.state}`} />)}
                </div>}
            </Card>
        </>
    );
}

export function ListShell<T, R extends Meta & { items: T[] }>({ title, description, icon, severities, load, columns, rowKey, empty, testid, searchLabel = 'Search', version = 0, noSearch = false }: {
    title: string; description: string; icon: LucideIcon; severities?: boolean; load: Loader<R>; version?: number; noSearch?: boolean;
    columns: Column<T>[]; rowKey: (r: T) => string; empty: string; testid: string; searchLabel?: string;
}) {
    const { orgId } = useSession();
    const [q, setQ] = useState('');
    const [severity, setSeverity] = useState('');
    return (
        <>
            <PageHeader title={title} icon={icon} description={description} />
            <div className="flex flex-wrap items-end gap-3">
                {!noSearch && <SearchBox label={searchLabel} placeholder="Search" value={q} onSubmit={setQ} />}
                {severities && (
                    <label className="text-xs text-foreground-muted flex flex-col gap-1">Severity
                        <select className={selectCls} value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severity">
                            <option value="">Any</option>{['critical', 'high', 'medium', 'low', 'none', 'unscored'].map((x) => <option key={x} value={x}>{x}</option>)}
                        </select>
                    </label>
                )}
            </div>
            <Results key={`${orgId}|${q}|${severity}|${version}`} title={title} load={load} q={q} severity={severity} columns={columns} rowKey={rowKey} empty={empty} testid={testid} />
        </>
    );
}
