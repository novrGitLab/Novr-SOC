'use client';

// One discovered host: what was observed (with the evidence and confidence of each service), its history, and the vulnerability findings VLM
// holds for its address.
import Link from 'next/link';
import { useCallback } from 'react';
import { useParams } from 'next/navigation';
import { ArrowLeft, Server } from 'lucide-react';
import { EmptyState, PageHeader, Timeline, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { ApiErrorState, LoadingState } from '@/foundation/ui/states';
import { DataTable, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';
import { networksApi } from '../../../api';

const SEVERITY = { critical: 'critical', high: 'critical', medium: 'warning', low: 'neutral', info: 'neutral' } as const;
const EVENT: Record<string, string> = {
    host_appeared: 'First seen', host_returned: 'Seen again', host_not_seen: 'Not seen in a completed run', mac_changed: 'MAC address changed', hostname_changed: 'Name changed',
    service_opened: 'Service opened', service_closed: 'Service closed',
};

export default function HostPage() {
    const { networkId, hostId } = useParams<{ networkId: string; hostId: string }>();
    const { orgId } = useSession();
    const res = useResource(useCallback(() => networksApi.host(orgId, networkId, hostId), [orgId, networkId, hostId]));
    if (res.error) return <><PageHeader title="Host" icon={Server} /><ApiErrorState error={res.error} onRetry={res.reload} /></>;
    if (!res.data) return <><PageHeader title="Host" icon={Server} /><LoadingState label="Loading host" /></>;
    const { host: h, services, events, findings } = res.data;
    return (
        <>
            <PageHeader title={h.hostname || h.address} icon={Server}
                description={h.hostname ? h.address : undefined}
                meta={<><StatusPill tone={h.status === 'up' ? 'good' : 'neutral'} label={h.status === 'up' ? 'Seen in the latest run' : 'Not seen in the latest run'} /><span>First seen {fmt(h.first_seen_at)}</span><span>Last seen {fmt(h.last_seen_at)}</span></>}
                actions={<>
                    <Link href={`/app/networks/${networkId}`} className={btn('secondary')}><ArrowLeft className="w-3.5 h-3.5" aria-hidden />Network</Link>
                    {h.asset_id && <Link href={`/app/assets/${h.asset_id}`} className={btn('secondary')}>Asset record</Link>}
                </>} />
            <Card data-testid="host-summary">
                <dl className="grid grid-cols-2 md:grid-cols-4 gap-3 text-sm">
                    <div><dt className="text-[11px] text-foreground-muted">Address</dt><dd><code>{h.address}</code></dd></div>
                    <div><dt className="text-[11px] text-foreground-muted">MAC address</dt><dd>{h.mac_address ? <code>{h.mac_address}</code> : 'Not observed'}</dd></div>
                    <div><dt className="text-[11px] text-foreground-muted">System (a guess)</dt><dd>{h.os_guess ? `${h.os_guess} · confidence ${h.os_confidence}` : 'Not determined'}</dd></div>
                    <div><dt className="text-[11px] text-foreground-muted">Inventory</dt><dd>{h.asset_id ? 'In the asset inventory' : 'Not added yet'}</dd></div>
                </dl>
            </Card>
            <Card data-testid="host-services">
                <SectionTitle title="Services" hint="Open TCP ports and how each was identified. Confidence is low when only the port number is known" />
                <div className="mt-3">
                    <DataTable rows={services} rowKey={(s) => s.id} caption="Services" empty="No open services were observed." columns={[
                        { key: 'p', header: 'Port', render: (s) => <code>{s.port}/{s.protocol}</code> },
                        { key: 'st', header: 'State', render: (s) => <StatusPill tone={s.state === 'open' ? 'good' : 'neutral'} label={s.state === 'open' ? 'Open' : 'Closed now'} /> },
                        { key: 'sv', header: 'Service', render: (s) => s.service || 'Unidentified' },
                        { key: 'pr', header: 'Product', render: (s) => [s.product, s.version].filter(Boolean).join(' ') || '—' },
                        { key: 'c', header: 'Confidence', render: (s) => s.confidence },
                        { key: 'e', header: 'Evidence', render: (s) => <span className="text-[11px] text-foreground-muted">{s.evidence}{s.banner ? ` · “${s.banner.slice(0, 80)}”` : ''}</span> },
                        { key: 'ls', header: 'Last seen', render: (s) => fmt(s.last_seen_at) },
                    ]} />
                </div>
            </Card>
            <Card data-testid="host-findings">
                <SectionTitle title="Vulnerability findings" hint="From VLM scans of this address. Discovery itself never creates findings" />
                <div className="mt-3">
                    {findings.length === 0 ? <EmptyState compact title="No findings. This host has not been scanned, or nothing was found." />
                        : <DataTable rows={findings} rowKey={(f) => f.id} caption="Findings" columns={[
                            { key: 'sev', header: 'Severity', render: (f) => <StatusPill tone={SEVERITY[f.severity]} label={f.severity} /> },
                            { key: 't', header: 'Finding', render: (f) => <Link href={`/app/vms/findings/${f.id}`} className="text-purple hover:underline">{f.title}</Link> },
                            { key: 'po', header: 'Port', render: (f) => f.port ?? '—' },
                            { key: 'st', header: 'Status', render: (f) => f.status.replace(/_/g, ' ') },
                            { key: 'ls', header: 'Last seen', render: (f) => fmt(f.last_seen_at) },
                        ]} />}
                </div>
            </Card>
            <Card data-testid="host-history">
                <SectionTitle title="History" hint="Every change discovery observed, newest first" />
                <div className="mt-3">
                    {events.length === 0 ? <EmptyState compact title="No history yet." />
                        : <Timeline items={events.map((e) => ({ id: e.id, at: e.created_at, tone: e.kind.includes('closed') || e.kind.includes('not_seen') || e.kind.includes('changed') ? 'critical' : 'neutral', title: EVENT[e.kind] ?? e.kind.replace(/_/g, ' '), meta: fmt(e.created_at), body: e.detail }))} />}
                </div>
            </Card>
        </>
    );
}
