'use client';

// The lifecycle strip: Discover, Assess, Validate, Prioritize, Remediate, Verify, Close, with what needs a person's attention.
import { customerText } from '@/foundation/ui/names';
import Link from 'next/link';
import { useCallback } from 'react';
import { KpiCard, nf } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import { vlmApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';

const STAGE_HREF: Record<string, string> = {
    discover: '/app/vms/surface', assess: '/app/vms/scans', validate: '/app/vms/findings', prioritize: '/app/vms/risk',
    remediate: '/app/vms/remediation', verify: '/app/vms/remediation', close: '/app/vms/findings',
};

export function LifecycleOverview() {
    const { orgId } = useSession();
    const ov = useResource(useCallback(() => vlmApi.overview(orgId), [orgId]));
    return (
        <Loaded title="Vulnerability lifecycle" hint="Discover, assess, validate, prioritize, remediate, verify, close" data={ov.data} error={ov.error} reload={ov.reload} testid="vlm-overview">
            {(d) => (
                <div className="space-y-4">
                    <p className="text-xs flex items-center gap-2"><StatusPill tone={d.scanning === 'enabled' ? 'warning' : 'neutral'} label={`Scanning ${d.scanning}`} />
                        <span className="text-foreground-muted">Last scan {fmt(d.last_scan_at)} · capabilities ready {d.engines_ready} of {d.engines_total}</span></p>
                    <ol className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-2" aria-label="Lifecycle stages">
                        {d.stages.map((s, i) => (
                            <li key={s.key}>
                                <Link href={STAGE_HREF[s.key] ?? '/app/vms'} className="block h-full bg-card-muted rounded-xl p-3 hover:ring-2 hover:ring-purple/40" data-testid={`vlm-stage-${s.key}`}>
                                    <span className="text-[11px] uppercase tracking-wider text-foreground-muted">{i + 1}. {s.label}</span>
                                    <span className="block text-2xl font-semibold">{nf.format(s.count)}</span>
                                    {s.detail && <span className="block text-[11px] text-foreground-muted">{customerText(s.detail)}</span>}
                                </Link>
                            </li>
                        ))}
                    </ol>
                    <div className="grid grid-cols-2 xl:grid-cols-5 gap-3">
                        <KpiCard label="Exploited" value={d.exploited} tone={d.exploited ? 'critical' : 'neutral'} href="/app/vms/risk" reason="Unavailable" />
                        <KpiCard label="Known exploited (KEV)" value={d.kev_open} tone={d.kev_open ? 'critical' : 'neutral'} href="/app/vms/risk" reason="Unavailable" />
                        <KpiCard label="Overdue remediation" value={d.overdue} tone={d.overdue ? 'serious' : 'neutral'} href="/app/vms/remediation" reason="Unavailable" />
                        <KpiCard label="Waiting for a decision" value={d.pending_acceptances + d.pending_approvals} href="/app/vms/remediation" reason="Unavailable" />
                        <KpiCard label="Discovered, not authorized" value={d.discovered_pending_authorization} href="/app/vms/policy" reason="Unavailable" />
                    </div>
                    {d.caveats.length > 0 && <ul className="text-xs text-foreground-muted list-disc pl-5">{d.caveats.map((c) => <li key={c}>{c}</li>)}</ul>}
                </div>
            )}
        </Loaded>
    );
}
