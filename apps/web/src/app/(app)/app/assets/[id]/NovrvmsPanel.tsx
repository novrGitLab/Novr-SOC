'use client';

// The NovrVMS Agent on one asset: component health, last assessment (received vs processed), package and finding counts, assess now.
import Link from 'next/link';
import { useCallback } from 'react';
import { Card, SectionTitle, StatusPill, type Tone } from '@/components/features/vms/ui';
import { btn } from '@/components/features/vms/kit';
import { novrvmsApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { fmt } from '@/foundation/ui/pilot';
import { useAction } from '@/foundation/ui/module';
import { ApiErrorState, LoadingState } from '@/foundation/ui/states';
import { useResource } from '@/foundation/ui/useResource';

const TONE: Record<string, Tone> = { enrolled: 'good', processed: 'good', failed: 'critical', revoked: 'critical', disconnected: 'serious', queued: 'warning', processing: 'warning', enrollment_pending: 'warning' };

export function NovrvmsPanel({ assetId }: { assetId: string }) {
    const { orgId, can } = useSession();
    const { data, error, reload } = useResource(useCallback(() => novrvmsApi.assetStatus(orgId, assetId), [orgId, assetId]));
    const act = useAction();
    if (error) return <ApiErrorState error={error} onRetry={reload} />;
    if (!data) return <LoadingState label="Loading NovrVMS status" />;
    const a = data.last_assessment;
    return (
        <Card>
            <SectionTitle title="NovrVMS endpoint assessment" hint="Package inventory and vulnerability assessment by the NovrVMS Agent; independent of Wazuh and Greenbone"
                action={data.installed ? <StatusPill tone={TONE[data.component_status] ?? 'neutral'} label={data.component_status.replace(/_/g, ' ')} /> : <StatusPill tone="neutral" label="not installed" />} />
            {act.notice}
            {!data.installed ? <p className="mt-2 text-sm">No NovrVMS Agent is registered on this asset. Use Onboarding to create an enrollment link; the installer sets up NovrAgent, Wazuh and NovrVMS.</p> : (
                <div className="mt-3 grid grid-cols-1 md:grid-cols-4 gap-3 text-sm" data-testid="novrvms-status">
                    <div><p className="text-[11px] font-semibold text-foreground-muted">Agent</p>v{data.version || '—'}<p className="text-xs text-foreground-muted">last seen {fmt(data.last_seen_at)}</p>
                        <p className="text-xs">Remediation: {data.remediation_enabled ? 'enabled locally' : 'disabled by endpoint policy'}</p></div>
                    <div><p className="text-[11px] font-semibold text-foreground-muted">Last assessment</p>{a ? <><StatusPill tone={TONE[a.state] ?? 'neutral'} label={a.state} /><p className="text-xs text-foreground-muted">{fmt(a.collected_at)} · {a.package_count} packages</p>{a.error && <p className="text-xs text-red">{a.error}</p>}</> : 'None yet'}
                        {data.pending_assessment && <p className="text-xs">An assessment is requested and waiting for the agent.</p>}</div>
                    <div><p className="text-[11px] font-semibold text-foreground-muted">Inventory</p>{data.package_count} packages</div>
                    <div><p className="text-[11px] font-semibold text-foreground-muted">Findings</p><Link className="text-purple hover:underline" href="/app/vms/endpoint">{data.open_findings} open · {data.critical_high} critical/high</Link></div>
                </div>)}
            {data.installed && can('vms:scan') && <button className={`${btn('secondary')} mt-3`} disabled={act.busy || data.pending_assessment}
                onClick={() => void act.run(() => novrvmsApi.assess(orgId, assetId, 'requested from the asset page'), 'Requested. The agent collects it at its next check-in.').then(reload)}>Assess now</button>}
        </Card>
    );
}
