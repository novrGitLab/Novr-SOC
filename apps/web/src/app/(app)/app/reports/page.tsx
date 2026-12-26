'use client';

// The reporting centre overview: security performance, risk, operations, coverage and reporting activity, each drawn from the API that owns the data.
// A chart whose source is unavailable says so; nothing is estimated or filled in. Segments link to the records behind them.
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useCallback, useMemo, useState, type FormEvent, type ReactNode } from 'react';
import { FileBarChart } from 'lucide-react';
import { Notice, PageHeader, Select, btn, type Msg } from '@/components/features/vms/kit';
import { BarList, ChartCard, Donut, TimeChart, Legend, type Series } from '@/components/features/vms/charts';
import { CoverageBar, ChartGrid, Heatmap, MetricDelta, SLAGauge, ToggleTimeChart } from '@/components/features/vms/analytics';
import { Card, SectionTitle } from '@/components/features/vms/ui';
import { ApiError, STATE_TEXT, uiState } from '@/foundation/api/errors';
import { commandApi, postureApi, secopsApi, vmsxApi } from '@/foundation/api/modules';
import { newIdempotencyKey } from '@/foundation/api/paths';
import { useSession } from '@/foundation/session/SessionProvider';
import { Field } from '@/foundation/ui/pilot';
import { ApiErrorState } from '@/foundation/ui/states';
import { useResource } from '@/foundation/ui/useResource';
import { rows as trendRows } from '../_overview/shared';
import { reportsApi } from './api';
import { PERIODS, TEMPLATES, type ReportTypeKey } from './_ui/catalog';

const VULN: Series[] = [{ key: 'new', label: 'New findings', token: '--vz-sev-high' }, { key: 'resolved', label: 'Verified fixed', token: '--vz-good' }];
const INC: Series[] = [{ key: 'opened', label: 'Cases opened', token: '--vz-prog-3' }, { key: 'resolved', label: 'Cases resolved', token: '--vz-good' },
    { key: 'critical_high_alerts', label: 'Critical/high alerts', token: '--vz-sev-critical' }];
const REM: Series[] = [{ key: 'opened', label: 'Remediation tasks opened', token: '--vz-sev-high' }, { key: 'closed', label: 'Verified fixed', token: '--vz-good' }];
const SLA_WEEK: Series[] = [{ key: 'met', label: 'Met', token: '--vz-good' }, { key: 'breached', label: 'Breached', token: '--vz-sev-critical' }];
const REP: Series[] = [{ key: 'generated', label: 'Generated', token: '--vz-good' }, { key: 'failed', label: 'Failed', token: '--vz-sev-critical' }, { key: 'pending', label: 'In progress', token: '--vz-prog-3' }];
const SEV = ['critical', 'high', 'medium', 'low', 'info'] as const;
const SEV_TOKEN = { critical: '--vz-sev-critical', high: '--vz-sev-high', medium: '--vz-sev-medium', low: '--vz-sev-low', info: '--vz-sev-info' } as const;

/** One analytics section with its own error state, so one unavailable source never blanks the page. */
function Section({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
    return <section aria-label={title} className="space-y-3"><div><h2 className="text-sm font-bold uppercase tracking-wider text-foreground-muted">{title}</h2>{hint && <p className="text-xs text-foreground-muted">{hint}</p>}</div>{children}</section>;
}

const last2 = (t: { values: Record<string, number> }[] | undefined, k: string) => ({ now: t?.length ? (t[t.length - 1].values[k] ?? null) : null, prev: t && t.length > 1 ? (t[t.length - 2].values[k] ?? null) : null });

export default function ReportsOverviewPage() {
    const router = useRouter();
    const { orgId, can, session } = useSession();
    const [days, setDays] = useState<(typeof PERIODS)[number][0]>('30');
    const posture = useResource(useCallback(() => postureApi.overview(orgId), [orgId]));
    const assess = useResource(useCallback(() => postureApi.assessment(orgId), [orgId]));
    const sla = useResource(useCallback(() => secopsApi.performance(orgId, Number(days)), [orgId, days]));
    const vms = useResource(useCallback(() => vmsxApi.report(orgId), [orgId]));
    const reports = useResource(useCallback(() => reportsApi.list(orgId), [orgId]));
    const command = useResource(useCallback(() => (can('platform:monitor') ? commandApi.overview() : Promise.resolve(null)), [can]));

    const [type, setType] = useState<ReportTypeKey>('executive');
    const [format, setFormat] = useState<'json' | 'csv'>('json');
    const [msg, setMsg] = useState<Msg>(null);
    const [busy, setBusy] = useState(false);
    async function submit(e: FormEvent) {
        e.preventDefault(); setBusy(true); setMsg(null);
        try { const r = await reportsApi.requestSummary(orgId, Number(days), format, newIdempotencyKey('report'), type); router.push(`/app/reports/${r.id}`); }
        catch (err) { setMsg({ ok: false, text: (err instanceof ApiError && err.message) || STATE_TEXT[uiState(err)].body }); setBusy(false); }
    }

    const inc = posture.data?.incident_trend; const vul = posture.data?.vulnerability_trend;
    const slaTotals = useMemo(() => {
        const rs = sla.data?.rows ?? [];
        const met = rs.reduce((n, r) => n + r.response_met + r.resolution_met, 0); const br = rs.reduce((n, r) => n + r.response_breached + r.resolution_breached, 0);
        return { met, br, pct: met + br > 0 ? Math.round((100 * met) / (met + br)) : null };
    }, [sla.data]);
    const [renderedAt] = useState(() => Date.now());    // fixed for the page's lifetime: the 'last N days' cut-off must not move on re-render
    const repWeekly = useMemo(() => {
        const m = new Map<string, { day: string; generated: number; failed: number; pending: number }>();
        const since = renderedAt - Number(days) * 86_400_000;
        for (const r of reports.data?.items ?? []) {
            if (new Date(r.created_at).getTime() < since) continue;
            const d = new Date(r.created_at); d.setUTCDate(d.getUTCDate() - ((d.getUTCDay() + 6) % 7)); const day = d.toISOString().slice(0, 10);
            const row = m.get(day) ?? { day, generated: 0, failed: 0, pending: 0 };
            if (r.status === 'ready') row.generated++; else if (r.status === 'failed') row.failed++; else row.pending++;
            m.set(day, row);
        }
        return [...m.values()].sort((a, b) => a.day.localeCompare(b.day));
    }, [reports.data, days, renderedAt]);

    return (
        <>
            <PageHeader title="Reports" icon={FileBarChart} description={`Security performance, risk, operations and coverage for ${session.active_org.name}, drawn from live records. Segments open the records behind them.`}
                actions={<Select label="Period" options={PERIODS} value={days} onChange={setDays} />} />
            {can('reports:manage') && (
                <Card>
                    <SectionTitle title="Quick report" hint="Every type reads actual records; unavailable sources are listed as such. The Generate tab offers the full builder." />
                    <form onSubmit={submit} className="mt-3 flex flex-wrap items-end gap-3" data-testid="report-form">
                        <Select label="Report" options={TEMPLATES.filter((t) => t.type).map((t) => [t.type as ReportTypeKey, t.title] as const)} value={type} onChange={setType} />
                        <Select label="Format" options={[['json', 'JSON'], ['csv', 'CSV']] as const} value={format} onChange={setFormat} />
                        <Field label="Period"><span className="text-sm">{PERIODS.find((p) => p[0] === days)?.[1]}</span></Field>
                        <button type="submit" className={btn('primary', 'md')} disabled={busy} data-testid="report-submit">Generate report</button>
                    </form>
                    <p className="mt-3 text-[11px] text-foreground-muted">Downloads are JSON or CSV with a verified SHA-256; open a report to preview and print it from the browser. NovrSOC does not generate PDF files.</p>
                    <div className="mt-2"><Notice msg={msg} /></div>
                </Card>
            )}

            <Section title="Security performance" hint="Weekly series for the last 12 weeks; each tile compares the latest week with the one before.">
                <div className="grid grid-cols-2 xl:grid-cols-4 gap-3">
                    <MetricDelta label="Cases opened (week)" value={last2(inc, 'opened').now} previous={last2(inc, 'opened').prev} goodWhen="down" href="/app/cases" />
                    <MetricDelta label="Critical/high alerts (week)" value={last2(inc, 'critical_high_alerts').now} previous={last2(inc, 'critical_high_alerts').prev} goodWhen="down" href="/app/alerts" />
                    <MetricDelta label="New findings (week)" value={last2(vul, 'new').now} previous={last2(vul, 'new').prev} goodWhen="down" href="/app/vms/findings" />
                    <MetricDelta label="Findings verified fixed (week)" value={last2(vul, 'resolved').now} previous={last2(vul, 'resolved').prev} goodWhen="up" href="/app/vms/remediation" />
                </div>
                {posture.error ? <ApiErrorState error={posture.error} onRetry={posture.reload} /> : (
                    <ChartGrid cols={2}>
                        <ChartCard title="Incidents and alerts" hint="Cases opened and resolved, and critical or high alerts, per week" loading={!posture.data} empty={inc && inc.every((p) => Object.values(p.values).every((v) => !v)) ? { title: 'No activity in the last 12 weeks' } : null}>
                            {inc && <ToggleTimeChart data={trendRows(inc)} series={INC} kind="line" stacked={false} label="Incident trend" unit="per week" />}
                        </ChartCard>
                        <ChartCard title="Vulnerabilities" hint="New findings and findings verified fixed, per week" loading={!posture.data} empty={vul && vul.every((p) => Object.values(p.values).every((v) => !v)) ? { title: 'No findings activity in the last 12 weeks' } : null}>
                            {vul && <ToggleTimeChart data={trendRows(vul)} series={VULN} kind="bar" stacked={false} label="Vulnerability trend" unit="findings" />}
                        </ChartCard>
                    </ChartGrid>
                )}
                {assess.data && (
                    <ChartCard title="Remediation progress" hint="Remediation tasks opened and verified fixed, per week" empty={assess.data.remediation_trend.every((p) => Object.values(p.values).every((v) => !v)) ? { title: 'No remediation activity in the last 12 weeks' } : null}>
                        <TimeChart data={trendRows(assess.data.remediation_trend)} series={REM} kind="area" stacked={false} label="Remediation trend" unit="tasks" />
                        <Legend series={REM} data={trendRows(assess.data.remediation_trend)} />
                    </ChartCard>
                )}
            </Section>

            <Section title="Risk" hint="Severity and priority of what is open now.">
                {posture.error ? null : (
                    <ChartGrid>
                        <ChartCard title="Open findings by severity" loading={!posture.data} empty={posture.data && Object.values(posture.data.findings_by_severity).every((v) => !v) ? { title: 'No open findings' } : null}>
                            {posture.data && <Donut label="Open findings by severity" centerLabel="open" slices={SEV.map((k) => ({ key: k, label: k, value: posture.data!.findings_by_severity[k] ?? 0, token: SEV_TOKEN[k], href: `/app/vms/findings?severity=${k}` }))} />}
                        </ChartCard>
                        <ChartCard title="Open findings by priority" loading={!vms.data && !vms.error} empty={vms.error ? { title: 'Not available', body: 'Vulnerability data could not be read for your role.' } : null}>
                            {vms.data && <BarList label="Open findings by priority" items={(['P1', 'P2', 'P3', 'P4'] as const).map((p) => ({ key: p, label: p, value: vms.data!.by_priority[p] ?? 0, token: p === 'P1' ? '--vz-sev-critical' : p === 'P2' ? '--vz-sev-high' : p === 'P3' ? '--vz-sev-medium' : '--vz-sev-low', href: `/app/vms/findings?priority=${p}` }))} />}
                        </ChartCard>
                        <ChartCard title="Assets by criticality" loading={!posture.data} empty={posture.data && Object.values(posture.data.assets_by_criticality).every((v) => !v) ? { title: 'No assets in the inventory' } : null}>
                            {posture.data && <BarList label="Assets by criticality" items={Object.entries(posture.data.assets_by_criticality).map(([k, v]) => ({ key: k, label: k, value: v, href: `/app/assets?criticality=${k}` }))} />}
                        </ChartCard>
                    </ChartGrid>
                )}
                {vms.data && <p className="text-xs text-foreground-muted">Overdue remediation: <Link className="text-purple hover:underline" href="/app/vms/remediation">{vms.data.overdue_remediation}</Link> · scans completed (30 days): {vms.data.scans_completed_30d}. Explained risk and exploitation are in <Link className="text-purple hover:underline" href="/app/vms/risk">Risk intelligence</Link>.</p>}
            </Section>

            <Section title="Operational performance" hint={`SLA outcomes for the last ${days} days. MTTD and MTTR are not computed here: the API reports median response and resolution time per severity, shown below.`}>
                {sla.error ? <ApiErrorState error={sla.error} onRetry={sla.reload} /> : (
                    <ChartGrid>
                        <Card><SectionTitle title="SLA compliance" level={3} /><div className="mt-3">{sla.data ? <SLAGauge label="Targets met, response and resolution" percent={slaTotals.pct} caption={`${slaTotals.met} met · ${slaTotals.br} breached`} /> : <p className="text-xs">Loading</p>}</div></Card>
                        <ChartCard title="SLA outcomes by week" loading={!sla.data} empty={sla.data && sla.data.weekly.length === 0 ? { title: 'No cases with an SLA in this period' } : null}>
                            {sla.data && <TimeChart data={sla.data.weekly.map((w) => ({ day: w.week_start, met: w.met, breached: w.breached }))} series={SLA_WEEK} kind="bar" label="SLA outcomes by week" unit="cases" />}
                        </ChartCard>
                        <ChartCard title="Outcome by severity" loading={!sla.data} empty={sla.data && sla.data.rows.length === 0 ? { title: 'No data' } : null}>
                            {sla.data && <Heatmap label="SLA outcomes by severity" rows={sla.data.rows.map((r) => ({ key: r.severity, label: r.severity }))}
                                cols={[{ key: 'rm', label: 'Response met' }, { key: 'rb', label: 'Response breached' }, { key: 'sm', label: 'Resolution met' }, { key: 'sb', label: 'Resolution breached' }]}
                                cells={Object.fromEntries(sla.data.rows.map((r) => [r.severity, { rm: r.response_met, rb: r.response_breached, sm: r.resolution_met, sb: r.resolution_breached }]))} />}
                        </ChartCard>
                    </ChartGrid>
                )}
                {sla.data && sla.data.rows.length > 0 && (
                    <Card className="p-0 overflow-x-auto"><table className="w-full text-sm" aria-label="Median response and resolution time"><thead className="bg-card-muted"><tr className="text-left text-[11px] uppercase text-foreground-muted"><th className="px-3 py-2">Severity</th><th className="px-3 py-2">Cases</th><th className="px-3 py-2">Median response (min)</th><th className="px-3 py-2">Median resolution (min)</th></tr></thead>
                        <tbody className="divide-y divide-border">{sla.data.rows.map((r) => <tr key={r.severity}><td className="px-3 py-2 capitalize">{r.severity}</td><td className="px-3 py-2">{r.cases}</td><td className="px-3 py-2">{r.median_response_minutes ?? '—'}</td><td className="px-3 py-2">{r.median_resolution_minutes ?? '—'}</td></tr>)}</tbody></table></Card>
                )}
            </Section>

            <Section title="Coverage and posture" hint="Percent measurements from the posture assessment. A measurement without data is not shown as covered.">
                {posture.data && (
                    <ChartGrid cols={2}>
                        <ChartCard title="Measured coverage" empty={posture.data.measures.filter((m) => m.unit === 'percent' && m.state === 'ok' && m.value != null).length === 0 ? { title: 'No percent measurements have data yet' } : null}>
                            <BarList label="Coverage measurements" max={100} items={posture.data.measures.filter((m) => m.unit === 'percent' && m.state === 'ok' && m.value != null).map((m) => ({ key: m.key, label: m.label, value: Math.round(m.value as number), token: '--vz-prog-3', note: `${m.value}%` }))} />
                        </ChartCard>
                        <Card><SectionTitle title="Posture score" level={3} hint={posture.data.score.method} />
                            <div className="mt-3"><p className="text-4xl font-black tabular-nums" data-state={posture.data.score.state}>{posture.data.score.score ?? '—'}</p>
                                <p className="text-xs text-foreground-muted mt-1">{posture.data.score.state === 'ok' ? `Measurements cover ${posture.data.score.coverage_percent}% of the weight.` : `Withheld: measurements cover only ${posture.data.score.coverage_percent}% of the weight. Unassessed is not secure.`}</p>
                                <Link className="text-xs text-purple hover:underline" href="/app/posture">Open security posture</Link></div></Card>
                    </ChartGrid>
                )}
                {command.data && (
                    <ChartCard title="Risk by organization" hint="Critical findings, critical cases and critical alerts (24 h), for the organizations you may see" empty={command.data.organizations.length === 0 ? { title: 'No organizations' } : null}>
                        <BarList label="Critical items by organization" items={[...command.data.organizations].sort((a, b) => (b.critical_findings + b.critical_cases + b.critical_alerts_24h) - (a.critical_findings + a.critical_cases + a.critical_alerts_24h)).slice(0, 12)
                            .map((o) => ({ key: o.org.id, label: o.org.name, value: o.critical_findings + o.critical_cases + o.critical_alerts_24h, token: '--vz-sev-critical', note: `${o.critical_findings} findings · ${o.critical_cases} cases · ${o.critical_alerts_24h} alerts` }))} />
                    </ChartCard>
                )}
                {posture.data && <div className="grid sm:grid-cols-2 gap-x-6">{posture.data.sources.slice(0, 8).map((s) => <CoverageBar key={s.connector} label={`${s.connector.replace(/_/g, ' ')}: ${s.state.replace(/_/g, ' ')}`} covered={s.state === 'connected' ? 1 : 0} total={1} />)}</div>}
            </Section>

            <Section title="Reporting activity" hint={`Reports requested in the last ${days} days, by week.`}>
                <ChartCard title="Reports generated" loading={!reports.data && !reports.error} empty={repWeekly.length === 0 ? { title: 'No reports in this period', body: can('reports:manage') ? 'Generate one above.' : undefined } : null}>
                    <TimeChart data={repWeekly} series={REP} kind="bar" label="Reports by week" unit="reports" />
                </ChartCard>
                <p className="text-xs text-foreground-muted">Scheduled reports, delivery success and failed deliveries are not recorded by the platform yet: see <Link className="text-purple hover:underline" href="/app/reports/delivery">Delivery and subscriptions</Link>.</p>
            </Section>
        </>
    );
}
