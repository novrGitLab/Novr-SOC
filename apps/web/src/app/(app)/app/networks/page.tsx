'use client';

// Private networks overview: totals, the service state, and every registered network with its connection and last-seen time.
import Link from 'next/link';
import { useCallback } from 'react';
import { Cable, Plus } from 'lucide-react';
import { EmptyState, KpiCard, PageHeader, btn } from '@/components/features/vms/kit';
import { Card, StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';
import { CONNECTION, NETWORK_STATE, envLabel, networksApi, type NetworkSummary } from './api';

export default function NetworksPage() {
    const { orgId, can } = useSession();
    const list = useResource(useCallback(() => networksApi.list(orgId), [orgId]));
    const manage = can('networks:manage');
    const t = list.data?.totals;
    const add = manage && <Link href="/app/networks/new" className={btn('primary', 'md')} data-testid="add-network"><Plus className="w-3.5 h-3.5" aria-hidden />Add network</Link>;
    return (
        <>
            <PageHeader title="Private networks" icon={Cable} actions={add || undefined}
                description="Connect networks that are not on the internet. Register a network and its address ranges, install a connector inside it, and watch its health. Registering a network does not authorize scanning." />
            {list.data && list.data.service.state !== 'ready' && (
                <Card data-testid="networks-service-state"><p className="text-xs"><strong>Connectors are not available yet.</strong> <span className="text-foreground-muted">{list.data.service.detail}</span></p></Card>
            )}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3" data-testid="networks-totals">
                <KpiCard label="Private networks" value={t?.networks ?? null} reason="Loading" loading={!t && !list.error} />
                <KpiCard label="Connected" value={t?.connected ?? null} tone={t && t.connected > 0 ? 'good' : 'neutral'} loading={!t && !list.error} />
                <KpiCard label="Offline" value={t?.offline ?? null} tone={t && t.offline > 0 ? 'critical' : 'neutral'} loading={!t && !list.error} />
                <KpiCard label="Registered connectors" value={t?.connectors ?? null} sub={t ? `${t.connectors_online} online` : undefined} loading={!t && !list.error} />
            </div>
            <Loaded title="Networks" data={list.data} error={list.error} reload={list.reload} testid="networks-table">
                {(d) => d.items.length === 0
                    ? <EmptyState icon={Cable} title="No private networks yet"
                        body="Register an office, data centre or cloud network to make it reachable for approved security assessments."
                        action={manage ? <Link href="/app/networks/new" className={btn('primary', 'md')}><Plus className="w-3.5 h-3.5" aria-hidden />Add your first network</Link> : undefined} />
                    : <DataTable<NetworkSummary> rows={d.items} rowKey={(n) => n.id} caption="Private networks" columns={[
                        { key: 'name', header: 'Network', render: (n) => <Link href={`/app/networks/${n.id}`} className="font-semibold text-purple hover:underline">{n.name}</Link> },
                        { key: 'env', header: 'Type', render: (n) => envLabel(n.environment) },
                        { key: 'status', header: 'Status', render: (n) => <StatusPill tone={CONNECTION[n.connection].tone} label={CONNECTION[n.connection].label} /> },
                        { key: 'state', header: 'Readiness', render: (n) => <span title={n.state_reason}><StatusPill tone={NETWORK_STATE[n.state].tone} label={NETWORK_STATE[n.state].label} /></span> },
                        { key: 'ranges', header: 'Ranges', render: (n) => <span className="tabular-nums">{n.cidrs_approved} approved{n.cidrs_pending ? `, ${n.cidrs_pending} waiting` : ''}</span> },
                        { key: 'conn', header: 'Connectors', render: (n) => <span className="tabular-nums">{n.connectors_online} of {n.connectors_total} online</span> },
                        { key: 'seen', header: 'Last seen', render: (n) => fmt(n.last_seen_at) },
                    ]} />}
            </Loaded>
        </>
    );
}
