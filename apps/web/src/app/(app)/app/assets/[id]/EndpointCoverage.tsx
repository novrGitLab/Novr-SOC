'use client';

// Endpoint coverage of one asset: Wazuh, the Greenbone endpoint agent and Greenbone/Nmap network assessment are three independent
// dimensions. Each one is "current" only on positive, recent evidence; none stands in for another. Components and addresses are
// listed from records (addresses are time-aware observations, never an identity).
import { useCallback } from 'react';
import { Card, SectionTitle, StatusPill, type Tone } from '@/components/features/vms/ui';
import { novragentApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, fmt } from '@/foundation/ui/pilot';
import { ApiErrorState, LoadingState } from '@/foundation/ui/states';
import { useResource } from '@/foundation/ui/useResource';

const TONE: Record<string, Tone> = {
    current: 'good', enrolled: 'good', running: 'good',
    assessment_pending: 'warning', awaiting_authorization: 'warning', enrollment_pending: 'warning', install_pending: 'warning', scheduled: 'warning',
    awaiting_route: 'warning', stale: 'serious', overdue: 'serious', disconnected: 'serious', unreachable: 'serious',
    failed: 'critical', revoked: 'critical', unsupported: 'neutral', not_installed: 'neutral', no_controller: 'neutral', not_in_scope: 'neutral',
};
const OVERALL: Record<string, { tone: Tone; label: string }> = {
    full: { tone: 'good', label: 'Full coverage' }, partial: { tone: 'warning', label: 'Partial coverage' },
    attention: { tone: 'serious', label: 'Attention required' }, none: { tone: 'neutral', label: 'No coverage evidence' },
};
const DIMENSIONS = [['wazuh', 'Wazuh endpoint agent'], ['greenbone_agent', 'Greenbone endpoint agent'], ['network', 'Network assessment']] as const;
const label = (s: string) => s.replace(/_/g, ' ');

export function EndpointCoverage({ assetId }: { assetId: string }) {
    const { orgId } = useSession();
    const { data, error, reload } = useResource(useCallback(() => novragentApi.coverage(orgId, assetId), [orgId, assetId]));
    if (error) return <ApiErrorState error={error} onRetry={reload} />;
    if (!data) return <LoadingState label="Loading endpoint coverage" />;
    const overall = OVERALL[data.overall] ?? OVERALL.none;
    return (
        <Card>
            <SectionTitle title="Endpoint coverage" hint="Independent evidence from Wazuh, the Greenbone endpoint agent and network scans; none replaces another"
                action={<StatusPill tone={overall.tone} label={overall.label} />} />
            <div className="mt-3 grid grid-cols-1 md:grid-cols-3 gap-3" data-testid="coverage-dimensions">
                {DIMENSIONS.map(([key, title]) => {
                    const d = data[key];
                    return (
                        <div key={key} className="rounded border border-border p-3" data-testid={`coverage-${key}`}>
                            <p className="text-[11px] font-semibold text-foreground-muted">{title}</p>
                            <p className="mt-1"><StatusPill tone={TONE[d.state] ?? 'neutral'} label={label(d.state)} /></p>
                            <p className="mt-1 text-xs text-foreground-muted">{d.reason}</p>
                            {d.last_evidence_at && <p className="mt-1 text-[11px] text-foreground-muted">last evidence {fmt(d.last_evidence_at)}</p>}
                            {d.vendor_maturity && <p className="mt-1 text-[11px] text-foreground-muted">vendor status: {label(d.vendor_maturity)}</p>}
                        </div>
                    );
                })}
            </div>
            {data.missing.length > 0 && <p className="mt-3 text-xs">Missing: {data.missing.map(label).join(', ')}.</p>}
            {data.open_identity_conflicts > 0 && <p className="mt-1 text-xs">{data.open_identity_conflicts} identity conflict(s) need review before this asset can be trusted.</p>}
            <div className="mt-4 grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div>
                    <p className="text-xs font-semibold mb-2">Installed components</p>
                    <DataTable testid="coverage-components" rows={data.components} rowKey={(r) => r.id} empty="No NovrAgent, Wazuh or Greenbone component is recorded for this asset." columns={[
                        { key: 'c', header: 'Component', render: (r) => label(r.component) },
                        { key: 's', header: 'Status', render: (r) => <StatusPill tone={TONE[r.status] ?? 'neutral'} label={label(r.status)} /> },
                        { key: 'v', header: 'Version', render: (r) => r.version || '-' },
                        { key: 'l', header: 'Last seen', render: (r) => <span className="text-xs">{r.last_seen_at ? fmt(r.last_seen_at) : '-'}</span> },
                    ]} />
                </div>
                <div>
                    <p className="text-xs font-semibold mb-2">Addresses (observations over time)</p>
                    <DataTable testid="coverage-addresses" rows={data.addresses} rowKey={(r) => `${r.address}-${r.interface_name}-${r.source}`} empty="No address has been observed." columns={[
                        { key: 'a', header: 'Address', render: (r) => <span className="font-mono text-xs">{r.address}</span> },
                        { key: 'i', header: 'Interface', render: (r) => r.interface_name || '-' },
                        { key: 'src', header: 'Source', render: (r) => r.source },
                        { key: 'act', header: 'State', render: (r) => <StatusPill tone={r.active ? 'good' : 'neutral'} label={r.active ? 'current' : 'historical'} /> },
                        { key: 'ls', header: 'Last seen', render: (r) => <span className="text-xs">{fmt(r.last_seen_at)}</span> },
                    ]} />
                </div>
            </div>
        </Card>
    );
}
