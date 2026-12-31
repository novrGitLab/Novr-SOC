'use client';

// SIEM workspace: the log sources that feed the platform, their health, and the volume each has delivered. Only what the API records is shown.
// Event search, detection rule authoring, correlation and retention controls are not part of the API yet and are listed with their dependencies.
import Link from 'next/link';
import { useCallback, useMemo } from 'react';
import { DatabaseZap } from 'lucide-react';
import { PageHeader, Tag, nf } from '@/components/features/vms/kit';
import { BarList, ChartCard, Donut } from '@/components/features/vms/charts';
import { CoverageBar } from '@/components/features/vms/analytics';
import { Card, SectionTitle, StatusPill, type Tone } from '@/components/features/vms/ui';
import { sourcesApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';

const TONE: Record<string, Tone> = { receiving: 'good', quiet: 'warning', silent: 'serious', never_received: 'serious', disabled: 'neutral', retired: 'neutral', pending_verification: 'warning' };
const TOKEN: Record<string, string> = { receiving: '--vz-good', quiet: '--vz-warning', silent: '--vz-serious', never_received: '--vz-critical', disabled: '--vz-neutral', pending_verification: '--vz-prog-3', retired: '--vz-neutral' };
const NOT_YET = [
    ['Event explorer', 'a search API over stored events'], ['Detection rules', 'a rule authoring and versioning API; rules run in Endpoint Intelligence today and appear as alerts'],
    ['Correlation', 'a correlation rule store; case correlation is available inside each case'], ['Retention and storage', 'index retention and size metrics from the indexer'],
] as const;

export default function SiemPage() {
    const { orgId, session } = useSession();
    const list = useResource(useCallback(() => sourcesApi.list(orgId), [orgId]));
    const items = useMemo(() => list.data?.items ?? [], [list.data]);
    const byStatus = useMemo(() => { const m: Record<string, number> = {}; for (const s of items) m[s.status] = (m[s.status] ?? 0) + 1; return m; }, [items]);
    const total = items.reduce((n, s) => n + s.event_count, 0);
    const healthy = items.filter((s) => s.status === 'receiving').length;
    return (
        <>
            <PageHeader title="SIEM" icon={DatabaseZap} description={`Log sources of ${session.active_org.name}: what is receiving, what has gone quiet, and how much each has delivered.`} />
            <Loaded title="Log source health" data={list.data} error={list.error} reload={list.reload} testid="siem-health">
                {() => (
                    <div className="space-y-4">
                        <div className="grid grid-cols-2 xl:grid-cols-4 gap-3">
                            <Card><p className="text-[11px] uppercase text-foreground-muted">Log sources</p><p className="text-2xl font-semibold">{nf.format(items.length)}</p></Card>
                            <Card><p className="text-[11px] uppercase text-foreground-muted">Receiving now</p><p className="text-2xl font-semibold">{nf.format(healthy)}</p></Card>
                            <Card><p className="text-[11px] uppercase text-foreground-muted">Silent or never received</p><p className="text-2xl font-semibold">{nf.format((byStatus.silent ?? 0) + (byStatus.never_received ?? 0))}</p></Card>
                            <Card><p className="text-[11px] uppercase text-foreground-muted">Events delivered (all time)</p><p className="text-2xl font-semibold">{nf.format(total)}</p></Card>
                        </div>
                        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                            <ChartCard title="Sources by status" empty={items.length === 0 ? { title: 'No log sources registered', body: 'Add a source from Onboarding.' } : null}>
                                <Donut label="Sources by status" centerLabel="sources" slices={Object.entries(byStatus).map(([k, v]) => ({ key: k, label: k.replace(/_/g, ' '), value: v, token: (TOKEN[k] ?? '--vz-neutral') as never }))} />
                            </ChartCard>
                            <ChartCard title="Events delivered by source" hint="Total events since each source was registered" empty={total === 0 ? { title: 'No events delivered yet' } : null}>
                                <BarList label="Events by source" items={[...items].sort((a, b) => b.event_count - a.event_count).slice(0, 10).map((s) => ({ key: s.id, label: s.name, value: s.event_count }))} />
                            </ChartCard>
                        </div>
                        <CoverageBar label="Sources currently receiving" covered={healthy} total={items.length} />
                        <DataTable rows={items} rowKey={(s) => s.id} empty="No log sources registered." columns={[
                            { key: 'n', header: 'Source', render: (s) => <span className="font-semibold">{s.name}<span className="block text-[11px] font-normal text-foreground-muted">{s.host}{s.port ? `:${s.port}` : ''} · {s.kind} {s.protocol}</span></span> },
                            { key: 'd', header: 'Device', render: (s) => <Tag>{s.device_type.replace(/_/g, ' ')}</Tag> },
                            { key: 's', header: 'Status', render: (s) => <StatusPill tone={TONE[s.status] ?? 'neutral'} label={s.status.replace(/_/g, ' ')} /> },
                            { key: 'e', header: 'Events', render: (s) => <span className="tabular-nums">{nf.format(s.event_count)}</span> },
                            { key: 'l', header: 'Last event', render: (s) => <span className="text-xs">{fmt(s.last_event_at)}</span> },
                        ]} />
                    </div>
                )}
            </Loaded>
            <Card data-testid="siem-dependencies">
                <SectionTitle title="Not available yet" hint="These SIEM capabilities have no API behind them, so they are not shown" />
                <ul className="mt-3 text-sm space-y-1">{NOT_YET.map(([t, d]) => <li key={t}><span className="font-semibold">{t}</span> <span className="text-foreground-muted">needs {d}.</span></li>)}</ul>
                <p className="mt-3 text-xs text-foreground-muted">Detections already raised are in <Link className="text-purple hover:underline" href="/app/alerts">Alerts</Link>; add or verify sources in <Link className="text-purple hover:underline" href="/app/onboarding">Onboarding</Link>.</p>
            </Card>
        </>
    );
}
