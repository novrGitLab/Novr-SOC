'use client';

// Threat Insights workspace: a deterministic aggregation of EVERY attributed alert of the organization (no model,
// no per-alert AI call): trend, volume over time, severity, rule trends, most affected endpoints, recurring behaviour,
// MITRE ATT&CK techniques, intelligence matches, suspicious indicators, correlated sources and the known data gaps.
// Each list links to the alerts, cases or indicators behind it.
import Link from 'next/link';
import { useCallback, useState } from 'react';
import { TrendingDown, TrendingUp, Minus } from 'lucide-react';
import { Tag } from '@/components/features/vms/kit';
import { BarList, ChartCard, Donut, Legend, TimeChart, type Series, type Token } from '@/components/features/vms/charts';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import { msspApi } from '@/foundation/api/mssp';
import { useSession } from '@/foundation/session/SessionProvider';
import { Grid } from '@/foundation/ui/module';
import { DataTable } from '@/foundation/ui/pilot';
import { ApiErrorState, LoadingState } from '@/foundation/ui/states';
import { useResource } from '@/foundation/ui/useResource';

const SEV: Series[] = [{ key: 'critical', label: 'Critical', token: '--vz-sev-critical' }, { key: 'high', label: 'High', token: '--vz-sev-high' },
    { key: 'medium', label: 'Medium', token: '--vz-sev-medium' }, { key: 'low', label: 'Low', token: '--vz-sev-low' }];
const SEV_TOKEN: Record<string, Token> = { critical: '--vz-sev-critical', high: '--vz-sev-high', medium: '--vz-sev-medium', low: '--vz-sev-low' };
const PERIODS = [7, 30, 90];

function change(cur: number, prev: number | null | undefined) {
    if (prev === null || prev === undefined) return '';
    if (!prev) return cur ? 'new this period' : '';
    const pct = Math.round(((cur - prev) / prev) * 100);
    return `${pct >= 0 ? '+' : ''}${pct}% vs previous period`;
}

export function ThreatWorkspace() {
    const { orgId, can } = useSession();
    const [days, setDays] = useState(7);
    const { data, error, reload } = useResource(useCallback(() => msspApi.threatOverview(orgId, days), [orgId, days]));
    const picker = (
        <div className="flex gap-1" role="group" aria-label="Period">
            {PERIODS.map((d) => <button key={d} onClick={() => setDays(d)} aria-pressed={days === d}
                className={`px-2.5 py-1 rounded-lg text-xs border ${days === d ? 'border-purple text-purple font-semibold' : 'border-border text-foreground-muted'}`}>{d} days</button>)}
        </div>
    );
    if (error) return <ApiErrorState error={error} onRetry={reload} />;
    if (!data) return <LoadingState label="Aggregating the organization's alerts" />;
    const TrendIcon = data.trend === 'rising' ? TrendingUp : data.trend === 'falling' ? TrendingDown : Minus;
    return (
        <section className="space-y-4" data-testid="threat-workspace">
            <div className="flex flex-wrap items-center justify-between gap-2">
                <SectionTitle title="Security trend" hint={`All attributed alerts, last ${data.period_days} days, compared with the ${data.period_days} days before`} />
                {picker}
            </div>
            <Grid cols={4}>
                <Card><p className="text-[11px] font-semibold text-foreground-muted">Alerts</p>
                    <p className="mt-2 text-[26px] font-black tabular-nums">{data.total}</p>
                    <p className="mt-1 text-[11px] text-foreground-muted flex items-center gap-1"><TrendIcon className="w-3.5 h-3.5" aria-hidden />
                        {data.trend === 'no_data' ? 'No alerts in either period' : `${data.trend} · ${change(data.total, data.previous_total)}`}</p></Card>
                <Card><p className="text-[11px] font-semibold text-foreground-muted">Intelligence matches</p>
                    <p className="mt-2 text-[26px] font-black tabular-nums">{data.ti_matches}</p>
                    <p className="mt-1 text-[11px] text-foreground-muted">{data.ti_matches_confirmed} confirmed by an analyst</p></Card>
                <Card><p className="text-[11px] font-semibold text-foreground-muted">Cases opened</p>
                    <p className="mt-2 text-[26px] font-black tabular-nums">{data.cases_opened}</p>
                    <p className="mt-1 text-[11px] text-foreground-muted">{data.alerts_in_cases} alert(s) are evidence in a case</p></Card>
                <Card><p className="text-[11px] font-semibold text-foreground-muted">Correlated sources</p>
                    <p className="mt-2 text-[26px] font-black tabular-nums">{data.correlated_sources.length}</p>
                    <p className="mt-1 text-[11px] text-foreground-muted">addresses seen on several endpoints or rules</p></Card>
            </Grid>
            <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
                <ChartCard title="Alert volume by severity" className="xl:col-span-2" empty={data.by_day.length === 0 ? { title: 'No alerts in this period' } : null} height={240}>
                    <TimeChart data={data.by_day as unknown as Record<string, unknown>[]} series={SEV} kind="bar" label="Alerts per day by severity" unit="alerts" />
                    <Legend series={SEV} data={data.by_day as unknown as Record<string, unknown>[]} />
                </ChartCard>
                <ChartCard title="Severity distribution" empty={data.total === 0 ? { title: 'No alerts in this period' } : null} height={240}>
                    <Donut label="Alerts by severity" centerLabel={`${data.total}`} slices={data.by_severity.map((s) => ({ key: s.key, label: `${s.key} (${change(s.count, s.previous) || 'no comparison'})`, value: s.count, token: SEV_TOKEN[s.key] ?? '--vz-sev-info' }))} />
                </ChartCard>
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <Card><SectionTitle title="Endpoint Intelligence rule trends" hint="Most frequent rules, with the change against the previous period" />
                    <div className="mt-3 max-h-96 overflow-y-auto">
                        <BarList label="Rules" items={data.top_rules.map((r) => ({ key: r.key, value: r.count, note: change(r.count, r.previous),
                            label: <span><span className="font-mono">{r.key}</span> {r.label}</span>,
                            href: can('alerts:read') ? `/app/alerts?rule=${encodeURIComponent(r.key)}` : undefined }))} />
                        {data.top_rules.length === 0 && <p className="text-sm text-foreground-muted">No alerts in this period.</p>}
                    </div></Card>
                <Card><SectionTitle title="Most affected endpoints" hint="Endpoints and registered log sources with the most alerts" />
                    <div className="mt-3 max-h-96 overflow-y-auto">
                        <BarList label="Endpoints" items={data.top_endpoints.map((e) => ({ key: e.key, value: e.count, label: e.label || e.key }))} />
                        {data.top_endpoints.length === 0 && <p className="text-sm text-foreground-muted">No alerts in this period.</p>}
                    </div></Card>
                <Card><SectionTitle title="MITRE ATT&CK techniques" hint="Techniques named by the alerts' detection rules" />
                    <div className="mt-3 flex flex-wrap gap-1.5 max-h-60 overflow-y-auto">
                        {data.top_mitre.length === 0 && <p className="text-sm text-foreground-muted">No technique mapped in this period.</p>}
                        {data.top_mitre.map((t) => <a key={t.key} href={`https://attack.mitre.org/techniques/${t.key.replace('.', '/')}/`} target="_blank" rel="noreferrer noopener"><Tag>{t.key} · {t.count}</Tag></a>)}
                    </div></Card>
                <Card><SectionTitle title="Recurring behaviour" hint="The same rule on the same endpoint on several days" />
                    <div className="mt-3 max-h-72 overflow-y-auto">
                        <DataTable rows={data.recurring} rowKey={(r) => `${r.rule_id}-${r.agent_name}`} empty="No recurring behaviour." columns={[
                            { key: 'r', header: 'Rule', render: (r) => <span className="break-words"><span className="font-mono">{r.rule_id}</span> {r.description}</span> },
                            { key: 'a', header: 'Endpoint', render: (r) => <span className="break-words">{r.agent_name}</span> },
                            { key: 'd', header: 'Days', render: (r) => r.days_seen },
                            { key: 'n', header: 'Alerts', render: (r) => r.count },
                        ]} />
                    </div></Card>
                <Card><SectionTitle title="Correlated activity" hint="Source addresses seen against several endpoints or rules" />
                    <div className="mt-3 max-h-72 overflow-y-auto">
                        <DataTable rows={data.correlated_sources} rowKey={(r) => r.src_ip} empty="No correlated source." columns={[
                            { key: 'ip', header: 'Source', render: (r) => <span className="font-mono">{r.src_ip}</span> },
                            { key: 'e', header: 'Endpoints', render: (r) => r.endpoints },
                            { key: 'r', header: 'Rules', render: (r) => r.rules },
                            { key: 'n', header: 'Alerts', render: (r) => r.count },
                            { key: 'm', header: 'Indicator', render: (r) => r.matched_indicator ? <StatusPill tone="critical" label="known indicator" />
                                : <span className="text-[11px] text-foreground-muted">no match (not proof of safety)</span> },
                        ]} />
                    </div></Card>
                <Card><SectionTitle title="Suspicious indicators" hint="Indicators matched by this period's alerts" />
                    <div className="mt-3 max-h-72 overflow-y-auto">
                        <DataTable rows={data.suspicious_indicators} rowKey={(r) => r.key} empty="No indicator matched in this period." columns={[
                            { key: 'v', header: 'Value', render: (r) => <span className="font-mono text-xs break-all">{r.key}</span> },
                            { key: 't', header: 'Type', render: (r) => <Tag>{r.label}</Tag> },
                            { key: 'n', header: 'Alerts', render: (r) => r.count },
                        ]} />
                    </div></Card>
            </div>
            <Card><SectionTitle title="Known limitations and data gaps" />
                <ul className="mt-2 list-disc list-inside text-xs text-foreground-muted space-y-1">{data.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul>
                <p className="mt-2 text-[11px] text-foreground-muted">Threat actor attribution is shown only from centrally maintained, cited profiles (<Link className="underline" href="/app/insights/actors">Threat actors</Link>); this view never names an actor on its own.</p>
            </Card>
        </section>
    );
}
