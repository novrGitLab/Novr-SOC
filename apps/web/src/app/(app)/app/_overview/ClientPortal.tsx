'use client';

// The organization portal's landing page: a read-only, reporting-focused view of the member's OWN organization
// (NovrSOC is a managed service: investigations, SOAR, scanning and providers stay with NovrSOC operators).
// Every figure comes from /api/v1/mssp/client-overview (row-level security: this organization only).
import Link from 'next/link';
import { useCallback } from 'react';
import { Bell, FileText, LayoutDashboard, Monitor, Plug, ShieldAlert, ShieldCheck } from 'lucide-react';
import { PageHeader, SeverityBadge, Tag, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill, type Tone } from '@/components/features/vms/ui';
import { msspApi } from '@/foundation/api/mssp';
import { useSession } from '@/foundation/session/SessionProvider';
import { Grid } from '@/foundation/ui/module';
import { DataTable, fmt } from '@/foundation/ui/pilot';
import { ApiErrorState, LoadingState } from '@/foundation/ui/states';
import { useResource } from '@/foundation/ui/useResource';

const STATUS_TONE: Record<string, Tone> = { connected: 'good', pending: 'neutral', stale: 'warning', error: 'critical',
    disconnected: 'neutral', unconfigured: 'neutral', not_supported: 'neutral' };
const CASE_LABEL: Record<string, string> = { open: 'Open', in_progress: 'Being handled by NovrSOC', resolved: 'Resolved', closed: 'Closed' };

function Kpi({ label, value, sub, href, icon: Icon }: { label: string; value: string | number; sub?: string; href?: string; icon: typeof Bell }) {
    const body = (
        <div className="bg-card border border-border rounded-2xl p-4 min-h-28 h-full">
            <p className="text-[11px] font-semibold text-foreground-muted flex items-center gap-1.5"><Icon className="w-3.5 h-3.5" aria-hidden />{label}</p>
            <p className="mt-2 text-[26px] leading-none font-black tabular-nums text-foreground">{value}</p>
            {sub && <p className="mt-2 text-[11px] text-foreground-muted">{sub}</p>}
        </div>
    );
    return href ? <Link href={href} className="block hover:opacity-90">{body}</Link> : body;
}

export function ClientPortal() {
    const { orgId, can } = useSession();
    const { data, error, reload } = useResource(useCallback(() => msspApi.clientOverview(orgId), [orgId]));
    if (error) return <ApiErrorState error={error} onRetry={reload} />;
    if (!data) return <LoadingState label="Loading your security overview" />;
    const delta = data.alerts_30d - data.alerts_previous_30d;
    const vulns = data.vulnerabilities_open;
    const vulnTotal = Object.values(vulns).reduce((a, b) => a + b, 0);
    return (
        <>
            <PageHeader title={`${data.organization} security overview`} icon={LayoutDashboard}
                description="Your managed security service at a glance. NovrSOC analysts investigate and respond; this portal reports what they see and do for your organization."
                meta={<span className="text-[11px] text-foreground-muted">Updated {fmt(data.generated_at)}</span>} />
            <Grid cols={4}>
                <Kpi icon={ShieldAlert} label="Open incidents" value={data.open_incidents} sub={`${data.resolved_incidents_30d} resolved in the last 30 days`} />
                <Kpi icon={Bell} label="Security events (30 days)" value={data.alerts_30d}
                    sub={data.alerts_previous_30d || data.alerts_30d ? `${delta >= 0 ? '+' : ''}${delta} vs the previous 30 days` : 'No events recorded'} />
                <Kpi icon={Monitor} label="Monitored endpoints" value={data.endpoints} sub={`${data.endpoints_active} reported in the last 24 hours`}
                    href={can('endpoints:read') ? '/app/endpoints' : undefined} />
                <Kpi icon={ShieldCheck} label="Open vulnerabilities" value={vulnTotal}
                    sub={`${vulns.critical ?? 0} critical, ${vulns.high ?? 0} high`} href={can('vms:read') ? '/app/vms/findings' : undefined} />
            </Grid>
            <Card>
                <SectionTitle title="Incidents" hint="Cases NovrSOC opened for your organization and their current status" />
                <div className="mt-3 max-h-[28rem] overflow-y-auto">
                    <DataTable testid="client-incidents" rows={data.incidents} rowKey={(x) => x.id} empty="No incident has been opened for your organization."
                        columns={[
                            { key: 'n', header: 'Case', render: (x) => <span className="font-mono text-xs">#{x.number}</span> },
                            { key: 't', header: 'Incident', render: (x) => <span className="break-words">{x.title}</span> },
                            { key: 's', header: 'Severity', render: (x) => <SeverityBadge severity={x.severity} /> },
                            { key: 'st', header: 'Status', render: (x) => <StatusPill tone={x.status === 'resolved' || x.status === 'closed' ? 'good' : 'warning'} label={CASE_LABEL[x.status] ?? x.status} /> },
                            { key: 'a', header: 'Events', className: 'hidden md:table-cell', render: (x) => x.alerts },
                            { key: 'u', header: 'Last update', className: 'hidden md:table-cell', render: (x) => <span className="text-xs">{fmt(x.updated_at)}</span> },
                            { key: 'sla', header: 'Resolution due', className: 'hidden lg:table-cell', render: (x) => <span className="text-xs">{fmt(x.sla_resolution_due_at)}</span> },
                        ]} />
                </div>
            </Card>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <Card>
                    <SectionTitle title="Collection health" hint="Sources that send your security data to NovrSOC"
                        action={<Link href="/app/integrations" className={btn('ghost')}><Plug className="w-3.5 h-3.5" aria-hidden /> Integrations</Link>} />
                    <ul className="mt-3 divide-y divide-border max-h-80 overflow-y-auto">
                        {data.integrations.length === 0 && <li className="py-3 text-sm text-foreground-muted">No source is connected yet.</li>}
                        {data.integrations.map((i) => (
                            <li key={i.id} className="py-2.5 flex items-start justify-between gap-3 min-w-0">
                                <div className="min-w-0">
                                    <p className="text-sm font-semibold truncate">{i.name}</p>
                                    <p className="text-[11px] text-foreground-muted truncate">{i.type} · {i.configuration}</p>
                                </div>
                                <div className="text-right shrink-0">
                                    <StatusPill tone={STATUS_TONE[i.status] ?? 'neutral'} label={i.status.replace('_', ' ')} />
                                    <p className="text-[10px] text-foreground-muted">{i.last_success_at ? fmt(i.last_success_at) : 'no data yet'}</p>
                                </div>
                            </li>
                        ))}
                    </ul>
                </Card>
                <Card>
                    <SectionTitle title="Reports and notifications" />
                    <div className="mt-3 grid gap-2 text-sm">
                        <p className="flex items-center gap-2"><FileText className="w-4 h-4 text-foreground-muted" aria-hidden />
                            <span>{data.reports_available} report(s) available</span>
                            {can('reports:read') && <Link href="/app/reports" className={`${btn('ghost')} ml-auto`}>Open reports</Link>}</p>
                        <p className="flex items-center gap-2"><Bell className="w-4 h-4 text-foreground-muted" aria-hidden />
                            <span>{data.notifications_unread} unread notification(s)</span></p>
                        <p className="text-[11px] text-foreground-muted">Questions about an incident? Contact your NovrSOC service manager; analysts handle response actions and never act without the approvals your service agreement defines.</p>
                        <div className="flex flex-wrap gap-1.5 mt-1">
                            {can('vms:read') && <Link href="/app/vms" className={btn('secondary')}>Vulnerability posture</Link>}
                            {can('assets:read') && <Link href="/app/assets" className={btn('secondary')}>Assets</Link>}
                            {can('protection:read') && <Link href="/app/email" className={btn('secondary')}>Email security</Link>}
                            {can('protection:read') && <Link href="/app/brand" className={btn('secondary')}>Brand protection</Link>}
                            <Link href="/app/account" className={btn('secondary')}>My account</Link>
                            <Tag>Read-only portal</Tag>
                        </div>
                    </div>
                </Card>
            </div>
        </>
    );
}
