'use client';

// Security Operations management: one place to see how the SOC is running (SLA, automation, approvals, handover) and the
// honest readiness of the related modules. Every figure comes from the API; a module the platform status does not
// report on is shown as "no readiness signal", never as operational.
import Link from 'next/link';
import { useCallback } from 'react';
import { ClipboardCheck } from 'lucide-react';
import { PageHeader, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import { platformApi } from '@/foundation/api/platform';
import { secopsApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { Loaded } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';
import { soarApi } from '../soar/api';

const WORKSPACE = [
    { href: '/app/soar', label: 'SOAR operations centre', note: 'Run status, emergency stop, recommendations' },
    { href: '/app/playbooks', label: 'Playbooks', note: 'Response procedures and their steps', permission: 'cases:read' },
    { href: '/app/soar/runs', label: 'Activity and execution reporting', note: 'Every playbook run and its outcome' },
    { href: '/app/sla', label: 'SLA', note: 'Targets, breach indicators, performance', permission: 'cases:read' },
    { href: '/app/soar/rules', label: 'Rules and automation', note: 'Alert rules and automation events', permission: 'alerts:read' },
    { href: '/app/soar/approvals', label: 'Approvals', note: 'Pending and decided response approvals' },
    { href: '/app/handover', label: 'Handover', note: 'Shift handover notes and acknowledgement', permission: 'handover:write' },
];

// Related modules that stay in their own sections. `key` is the platform-status module key, when the platform reports one.
const RELATED = [
    { href: '/app/cnii', label: 'CNII monitoring', key: 'cnii', permission: 'cnii:read' },
    { href: '/app/email', label: 'Email security', permission: 'protection:read' },
    { href: '/app/brand', label: 'Brand protection', permission: 'protection:read' },
    { href: '/app/insights/sources', label: 'Intelligence sources', permission: 'intel:read' },
    { href: '/app/nhai', label: 'NHAAI analysis', key: 'nhai', permission: 'nhai:analyze' },
];

export default function SecurityOperationsManagement() {
    const { orgId, can } = useSession();
    const sla = useResource(useCallback(() => secopsApi.status(orgId), [orgId]));
    const approvals = useResource(useCallback(() => soarApi.approvals(orgId, true), [orgId]));
    const status = useResource(useCallback(() => platformApi.status(orgId), [orgId]));
    const modules = new Map((status.data?.modules ?? []).map((m) => [m.key, m]));

    return (
        <div className="space-y-6" data-testid="secops-management">
            <PageHeader icon={ClipboardCheck} title="Security Operations management"
                description="How the SOC is running: service levels, response approvals, and the readiness of related modules." />

            <div className="grid gap-4 md:grid-cols-2">
                <Card>
                    <SectionTitle title="SLA" hint="Open cases against their response and resolution targets." />
                    <Loaded title="SLA status" data={sla.data} error={sla.error} reload={sla.reload} testid="secops-sla">
                        {(d) => d.policies_configured === 0
                            ? <p className="text-sm text-foreground-muted">No SLA policy is configured, so no case is counted as met.
                                {can('cases:read') && <> <Link href="/app/sla" className="text-purple underline">Set targets</Link></>}</p>
                            : <ul className="text-sm space-y-1">{Object.entries(d.counts).map(([k, v]) =>
                                <li key={k} className="flex justify-between"><span className="capitalize">{k.replace(/_/g, ' ')}</span><span>{v}</span></li>)}</ul>}
                    </Loaded>
                </Card>
                <Card>
                    <SectionTitle title="Pending approvals" hint="Response actions waiting for a human decision." />
                    <Loaded title="Approvals" data={approvals.data} error={approvals.error} reload={approvals.reload} testid="secops-approvals">
                        {(d) => <p className="text-sm">{d.items.length === 0 ? 'Nothing is waiting for approval.'
                            : <>{d.items.length} waiting. <Link href="/app/soar/approvals" className="text-purple underline">Review</Link></>}</p>}
                    </Loaded>
                </Card>
            </div>

            <Card>
                <SectionTitle title="SOAR workspace" hint="Everything that automates or reports on response lives under SOAR." />
                <ul className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                    {WORKSPACE.filter((w) => !w.permission || can(w.permission)).map((w) => (
                        <li key={w.href}><Link href={w.href} className={`${btn('secondary')} block min-w-0 h-auto`}>
                            <span className="font-medium">{w.label}</span><span className="block text-[11px] text-foreground-muted">{w.note}</span></Link></li>
                    ))}
                </ul>
            </Card>

            <Card>
                <SectionTitle title="Related modules" hint="Readiness as reported by platform status. A module with no signal is not claimed operational." />
                <ul className="mt-3 divide-y divide-border text-sm" data-testid="secops-related">
                    {RELATED.filter((r) => !r.permission || can(r.permission)).map((r) => {
                        const m = r.key ? modules.get(r.key) : undefined;
                        return (
                            <li key={r.href} className="flex items-center gap-2 py-2" data-state={m?.state ?? 'unreported'}>
                                <span className="flex-1 min-w-0"><Link href={r.href} className="text-purple hover:underline">{r.label}</Link>
                                    {m?.note && <span className="block text-[11px] text-foreground-muted">{m.note}</span>}</span>
                                {m ? <StatusPill tone={m.state === 'live' ? 'good' : 'neutral'} label={m.state === 'live' ? 'Available' : m.state === 'restricted' ? 'Restricted' : 'Not available'} />
                                    : <StatusPill tone="neutral" label="No readiness signal" />}
                            </li>
                        );
                    })}
                </ul>
            </Card>
        </div>
    );
}
