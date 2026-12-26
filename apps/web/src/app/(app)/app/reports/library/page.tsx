'use client';

// The report library: every report generated for the active organization, searchable by title and filterable by category, type and status,
// with the distribution of what is in the library shown beside the table. Rows open the report; nothing here is copied from another organization.
import Link from 'next/link';
import { useCallback, useMemo, useState } from 'react';
import { FileBarChart } from 'lucide-react';
import { EmptyState, PageHeader, SearchBox, Select, btn, ExportCsvButton } from '@/components/features/vms/kit';
import { BarList, ChartCard, Donut } from '@/components/features/vms/charts';
import { Card, StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { ApiErrorState, LoadingState } from '@/foundation/ui/states';
import { fmtDateTime } from '@/foundation/ui/sources';
import { useResource } from '@/foundation/ui/useResource';
import { reportsApi } from '../api';
import { CATEGORY_OF, TITLE_OF, type Category } from '../_ui/catalog';

const STATUS_TONE = { ready: 'good', failed: 'critical', generating: 'warning', queued: 'neutral' } as const;
const CATS = [['all', 'All categories'], ['Executive', 'Executive'], ['Operational', 'Operational'], ['Technical', 'Technical'], ['Assurance', 'Assurance']] as const;
const STAT = [['all', 'Any status'], ['ready', 'Generated'], ['generating', 'Generating'], ['queued', 'Requested'], ['failed', 'Failed']] as const;

export default function LibraryPage() {
    const { orgId, can, session } = useSession();
    const { data, error, reload } = useResource(useCallback(() => reportsApi.list(orgId), [orgId]));
    const [q, setQ] = useState('');
    const [cat, setCat] = useState<'all' | Category>('all');
    const [st, setSt] = useState<(typeof STAT)[number][0]>('all');
    const rows = useMemo(() => (data?.items ?? []).filter((r) => (cat === 'all' || CATEGORY_OF[r.type] === cat) && (st === 'all' || r.status === st)
        && (!q || (TITLE_OF[r.type] ?? r.type).toLowerCase().includes(q.toLowerCase()))), [data, q, cat, st]);
    const byType = useMemo(() => { const m: Record<string, number> = {}; for (const r of data?.items ?? []) m[r.type] = (m[r.type] ?? 0) + 1; return m; }, [data]);
    const byStatus = useMemo(() => { const m: Record<string, number> = {}; for (const r of data?.items ?? []) m[r.status] = (m[r.status] ?? 0) + 1; return m; }, [data]);
    return (
        <>
            <PageHeader title="Report library" icon={FileBarChart} description={`Reports generated for ${session.active_org.name}.`}
                actions={can('reports:manage') ? <Link className={btn('primary')} href="/app/reports/generate">Generate a report</Link> : undefined} />
            {error ? <ApiErrorState error={error} onRetry={() => void reload()} /> : !data ? <LoadingState label="Loading reports" /> : (
                <>
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                        <ChartCard title="Reports by type" empty={data.items.length === 0 ? { title: 'No reports yet' } : null}>
                            <BarList label="Reports by type" items={Object.entries(byType).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ key: k, label: TITLE_OF[k] ?? k, value: v }))} />
                        </ChartCard>
                        <ChartCard title="Reports by status" empty={data.items.length === 0 ? { title: 'No reports yet' } : null}>
                            <Donut label="Reports by status" centerLabel="reports" slices={Object.entries(byStatus).map(([k, v]) => ({ key: k, label: k === 'ready' ? 'generated' : k, value: v,
                                token: k === 'ready' ? '--vz-good' : k === 'failed' ? '--vz-critical' : '--vz-prog-3' }))} />
                        </ChartCard>
                    </div>
                    <Card className="p-0 overflow-hidden">
                        <div className="p-3 border-b border-border flex flex-wrap gap-2 items-end">
                            <SearchBox label="Search reports" placeholder="Search by report title" value={q} onSubmit={setQ} />
                            <Select label="Category" options={CATS} value={cat} onChange={setCat} />
                            <Select label="Status" options={STAT} value={st} onChange={setSt} />
                            <ExportCsvButton filename="report-library.csv" rows={rows.map((r) => ({ report: TITLE_OF[r.type] ?? r.type, status: r.status, format: r.format, period_start: r.period_start, period_end: r.period_end, requested: r.created_at }))}
                                columns={[{ key: 'report', header: 'Report' }, { key: 'status', header: 'Status' }, { key: 'format', header: 'Format' }, { key: 'period_start', header: 'Period start' }, { key: 'period_end', header: 'Period end' }, { key: 'requested', header: 'Requested' }]} />
                        </div>
                        {rows.length === 0 ? <EmptyState compact title={data.items.length ? 'No report matches these filters' : 'No reports yet'}
                            body={data.items.length ? 'Clear a filter to see more.' : can('reports:manage') ? 'Generate the first report from a template.' : 'A report manager can generate reports for this organization.'} /> : (
                            <div className="overflow-x-auto">
                                <table className="w-full text-sm" data-testid="reports-table">
                                    <caption className="sr-only">Reports of {session.active_org.name}</caption>
                                    <thead className="bg-card-muted"><tr className="text-left text-[11px] uppercase tracking-wider text-foreground-muted">
                                        <th scope="col" className="px-4 py-3 font-semibold">Report</th><th scope="col" className="px-4 py-3 font-semibold">Category</th>
                                        <th scope="col" className="px-4 py-3 font-semibold">Period</th><th scope="col" className="px-4 py-3 font-semibold">Status</th>
                                        <th scope="col" className="px-4 py-3 font-semibold hidden md:table-cell whitespace-nowrap">Requested</th></tr></thead>
                                    <tbody className="divide-y divide-border">
                                        {rows.map((r) => (
                                            <tr key={r.id} data-report-id={r.id} className="hover:bg-card-muted/60 transition-colors">
                                                <td className="px-4 py-3"><Link href={`/app/reports/${r.id}`} className="font-semibold text-purple hover:underline">{TITLE_OF[r.type] ?? r.type}</Link>
                                                    <span className="block text-[11px] text-foreground-muted uppercase">{r.format}</span></td>
                                                <td className="px-4 py-3 text-xs">{CATEGORY_OF[r.type] ?? '—'}</td>
                                                <td className="px-4 py-3 text-xs">{new Date(r.period_start).toLocaleDateString('en-GB')} – {new Date(r.period_end).toLocaleDateString('en-GB')}</td>
                                                <td className="px-4 py-3"><StatusPill tone={STATUS_TONE[r.status as keyof typeof STATUS_TONE] ?? 'neutral'} label={r.status === 'ready' ? 'generated' : r.status} /></td>
                                                <td className="px-4 py-3 text-xs text-foreground-muted hidden md:table-cell whitespace-nowrap">{fmtDateTime(r.created_at)}</td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        )}
                    </Card>
                </>
            )}
        </>
    );
}
