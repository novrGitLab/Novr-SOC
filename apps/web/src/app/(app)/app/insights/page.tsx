'use client';

import Link from 'next/link';
import { useCallback, useState } from 'react';
import { Radar } from 'lucide-react';
import { Notice, PageHeader, Tag, btn, type Msg } from '@/components/features/vms/kit';
import { SectionTitle, StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Field, Loaded, TextInput, errorText, fmt } from '@/foundation/ui/pilot';
import { inputCls } from '@/foundation/ui/sources';
import { useResource } from '@/foundation/ui/useResource';
import { insightsApi } from './api';
import { RecordOverlay, Facts, Value } from '@/components/features/vms/RecordOverlay';
import { useOpenParam } from '@/components/features/vms/kit';
import { ThreatWorkspace } from './ThreatWorkspace';

export default function InsightsPage() {
    const { orgId, can } = useSession();
    const indicators = useResource(useCallback(() => insightsApi.indicators(orgId), [orgId]));
    const matches = useResource(useCallback(() => insightsApi.matches(orgId), [orgId]));
    const corr = useResource(useCallback(() => insightsApi.correlations(orgId, 168), [orgId]));
    const feeds = useResource(useCallback(() => insightsApi.feedRuns(orgId), [orgId]));
    const feedStatus = useResource(useCallback(() => insightsApi.feedStatus(orgId), [orgId]));
    const canManage = can('intel:manage');
    const retention = useResource(useCallback(() => (canManage ? insightsApi.retention(orgId) : Promise.resolve(null)), [orgId, canManage]));
    const [bundle, setBundle] = useState('');
    const [source, setSource] = useState('manual-upload');
    const [msg, setMsg] = useState<Msg>(null);
    const [open, setOpen] = useOpenParam('indicator');

    async function upload() {
        setMsg(null);
        try {
            const r = await insightsApi.uploadBundle(orgId, source, JSON.parse(bundle));
            setMsg({ ok: true, text: `Stored ${r.objects_stored} STIX object(s), ${r.indicators_imported} indicator(s), ${r.relationships} relationship(s); ${r.rejected.length} rejected.` });
            indicators.reload(); feeds.reload(); feedStatus.reload();
        } catch (e) { setMsg({ ok: false, text: e instanceof SyntaxError ? 'The bundle is not valid JSON.' : errorText(e) }); }
    }
    async function match() {
        setMsg(null);
        try { const r = await insightsApi.runMatch(orgId, 744); setMsg({ ok: true, text: `Scanned ${r.alerts_scanned} alert(s), ${r.new_matches} new match(es).` }); matches.reload(); corr.reload(); }
        catch (e) { setMsg({ ok: false, text: errorText(e) }); }
    }
    return (
        <>
            {open && <RecordOverlay testid="indicator-overlay" fetch={insightsApi.context} id={open} onClose={() => setOpen(null)}
                title={(d) => <span className="font-mono wrap-any">{d.indicator.value}</span>} subtitle={(d) => <>{d.indicator.type} · source {d.indicator.provenance.source} · TLP:{d.indicator.tlp.toUpperCase()}</>}
                sections={[{ title: 'Indicator', render: (d) => <><Facts data={d.indicator as unknown as Record<string, unknown>} />
                               {['ipv4', 'ipv6'].includes(d.indicator.type) && <p className="mt-2 text-sm" data-testid="indicator-country">
                                   Estimated country · {d.country ? <>{new Intl.DisplayNames(['en'], { type: 'region' }).of(d.country.code)} ({d.country.code})
                                       {' · '}<a className="underline" href="https://db-ip.com/" target="_blank" rel="noreferrer">DB-IP Country Lite</a> · {d.country.edition}</> : 'Unavailable'}
                               </p>}
                               {d.ip_observations?.map((o) => <div className="mt-2 text-sm" key={o.provider} data-testid="ip-observation">
                                   <strong>{{ ipregistry: 'Ipregistry', afrinic: 'AFRINIC RDAP', ripestat: 'RIPEstat' }[o.provider]}</strong> · {fmt(o.captured_at)}
                                   {Object.keys(o.fields).length ? <Facts data={o.fields} /> : <p>No provider record.</p>}</div>)}
                           </> },
                           { title: 'STIX relationships', render: (d) => d.related.length ? <Value v={d.related.map((r) => ({ relationship: r.relationship_type, type: r.type, name: r.name }))} /> : <p className="text-sm text-foreground-muted">No STIX relationships.</p> }]} />}
            <PageHeader title="Threat Insights" icon={Radar} description="The organization's security-intelligence workspace: every attributed alert aggregated deterministically (no AI call per event), matched against Threat Insights indicators (STIX 2.1, TAXII, ThreatFox and URLhaus feeds). Nothing is shared between organizations."
                actions={can('intel:manage') ? <button className={btn('primary')} onClick={() => void match()} data-testid="ti-match">Match last 31 days</button> : undefined} />
            <Notice msg={msg} />
            {can('alerts:read') && <ThreatWorkspace />}
            <Loaded title="Matches" data={matches.data} error={matches.error} reload={matches.reload}>
                {(d) => <DataTable testid="ti-matches" rows={d.items} rowKey={(m) => m.id} empty="No matches yet." columns={[
                    { key: 'i', header: 'Indicator', render: (m) => <span><Tag>{m.indicator.type}</Tag> <span className="font-mono">{m.indicator.value}</span></span> },
                    { key: 'a', header: 'Alert', render: (m) => <Link className="underline text-xs" href={`/app/alerts/${m.alert_id}`}>Open alert</Link> },
                    { key: 'c', header: 'Confidence', render: (m) => <span title={m.confidence.reasons.join('\n')}>{m.confidence.score} ({m.confidence.band})</span> },
                    { key: 'v', header: 'Verdict', render: (m) => m.verdict },
                ]} />}
            </Loaded>
            <div className="grid gap-5 lg:grid-cols-2">
                <Loaded title="Indicators" data={indicators.data} error={indicators.error}>
                    {(d) => <DataTable testid="ti-indicators" rows={d.items} rowKey={(i) => i.id} empty="No indicators yet." columns={[
                        { key: 'v', header: 'Indicator', render: (i) => <span><Tag>{i.type}</Tag> <span className="font-mono text-xs break-all">{i.value}</span></span> },
                        { key: 'p', header: 'Provenance', render: (i) => <span className="text-xs wrap-any">{i.provenance.source} · TLP:{i.tlp.toUpperCase()} · confidence {i.confidence}
                            <span className="block text-foreground-muted">ingested {fmt(i.provenance.imported_at)}{i.provenance.imported_by ? ` by ${i.provenance.imported_by}` : ''}{i.provenance.source_ref ? ` · ref ${i.provenance.source_ref}` : ''}{i.valid_until ? ` · valid until ${fmt(i.valid_until)}` : ''}</span></span> },
                        { key: 'x', header: '', render: (i) => <button className={btn('ghost')} onClick={() => setOpen(i.id)} data-testid="ti-context">Details</button> },
                    ]} />}
                </Loaded>
                <Loaded title="Correlations (7 days)" data={corr.data} error={corr.error}>
                    {(d) => d.items.length === 0 ? <p className="text-xs text-foreground-muted">No alerts share an observable or agent/rule pair.</p> : (
                        <ul className="text-sm space-y-1" data-testid="ti-correlations">{d.items.slice(0, 20).map((g) => (
                            <li key={g.basis + g.key}><Tag>{g.basis.replace(/_/g, ' ')}</Tag> {g.key} — {g.alert_ids.length} alerts, max {g.max_severity}</li>))}</ul>)}
                </Loaded>
            </div>
            <Loaded title="Ingestion status by source" hint="What this organization has received. A feeder that is off or failing before delivery leaves no record here" data={feedStatus.data} error={feedStatus.error} reload={feedStatus.reload}>
                {(d) => <DataTable testid="ti-feed-status" rows={d.sources} rowKey={(x) => x.source} empty="Nothing has been received. Feeds are off until a source is configured and enabled." columns={[
                    { key: 's', header: 'Source', render: (x) => <span className="wrap-any">{x.source}</span> },
                    { key: 'st', header: 'Status', render: (x) => <span data-state={x.state}><StatusPill tone={x.state === 'receiving' ? 'good' : x.state === 'stale' ? 'warning' : 'neutral'}
                        label={x.state === 'receiving' ? 'Receiving' : x.state === 'stale' ? 'No delivery in 24 h' : 'No feed run recorded'} /></span> },
                    { key: 'l', header: 'Last delivery', render: (x) => <span className="text-xs">{x.last_delivery_at ? fmt(x.last_delivery_at) : 'never'}</span> },
                    { key: 'w', header: 'Last 7 days', render: (x) => <span className="text-xs">{x.runs_7d} runs · {x.indicators_imported_7d} imported · {x.rejected_7d} rejected</span> },
                    { key: 'i', header: 'Indicators', render: (x) => <span className="text-xs">{x.indicators_active} active of {x.indicators_total}{Object.keys(x.tlp_counts).length ? ` · ${Object.entries(x.tlp_counts).map(([k, v]) => `TLP:${k.toUpperCase()} ${v}`).join(', ')}` : ''}</span> },
                ]} />}
            </Loaded>
            {canManage && (
                <Loaded title="Retention (dry run)" hint="Reports what a purge would affect. Nothing is deleted: no purge exists until the retention periods are approved" data={retention.data} error={retention.error} reload={retention.reload}>
                    {(d) => d && (
                        <div className="space-y-2 text-sm" data-testid="ti-retention" data-state={d.state}>
                            <p className="flex flex-wrap items-center gap-2">
                                <StatusPill tone={d.state === 'ok' ? 'good' : d.state === 'last_failed' ? 'critical' : 'neutral'}
                                    label={d.state === 'disabled' ? 'Disabled (no retention period set)' : d.state === 'never_run' ? 'Scheduled, not run yet' : d.state === 'ok' ? 'Last dry run succeeded' : 'Last dry run failed'} />
                                <span className="text-xs text-foreground-muted">Indicators: {d.indicators_days ? `${d.indicators_days} days` : 'not set'} · AI usage: {d.ai_usage_days ? `${d.ai_usage_days} days` : 'not set'} · every {d.interval_hours} h · deletion: not available</span>
                            </p>
                            {d.latest && d.latest.status === 'succeeded' && (
                                <p className="text-xs" data-testid="ti-retention-latest">{fmt(d.latest.ran_at)}: {d.latest.indicator_candidates} indicator(s) past validity would be eligible ({d.latest.indicator_with_matches} with matches) · {d.latest.ai_usage_candidates} AI usage row(s)</p>
                            )}
                            {d.latest && d.latest.status === 'failed' && (
                                <p className="text-xs text-red" role="alert">{fmt(d.latest.ran_at)}: the dry run failed ({(d.latest.error_code ?? 'error').replace(/_/g, ' ')}). It is retried after an hour. {d.last_success_at ? `Last success ${fmt(d.last_success_at)}.` : 'It has not succeeded yet.'}</p>
                            )}
                        </div>
                    )}
                </Loaded>
            )}
            <div className="grid gap-5 lg:grid-cols-2">
                <Loaded title="Feed runs" hint="STIX uploads and TAXII deliveries" data={feeds.data} error={feeds.error}>
                    {(d) => <DataTable rows={d.items} rowKey={(f) => f.id} empty="No feed has delivered yet. The TAXII feeder is disabled until a source is configured." columns={[
                        { key: 's', header: 'Source', render: (f) => <span className="wrap-any">{f.source}<span className="block text-[11px] text-foreground-muted font-mono">run {f.id.slice(0, 8)}{f.collection ? ` · ${f.collection}` : ''}</span></span> },
                        { key: 'n', header: 'Objects', render: (f) => `${f.objects_stored}/${f.objects_received} stored, ${f.rejected} rejected` },
                        { key: 't', header: 'When', render: (f) => <span className="text-xs">{fmt(f.received_at)}</span> },
                    ]} />}
                </Loaded>
                {can('intel:manage') && (
                    <div className="rounded-2xl border border-border bg-card p-4">
                        <SectionTitle title="Upload a STIX 2.1 bundle" hint="Validated against STIX 2.1; invalid objects are rejected and listed" />
                        <div className="mt-3 grid gap-2">
                            <Field label="Source name (provenance)"><TextInput value={source} onChange={(e) => setSource(e.target.value)} pattern="[a-z0-9_.-]{2,60}" /></Field>
                            <textarea className={`${inputCls} font-mono text-xs h-32`} value={bundle} onChange={(e) => setBundle(e.target.value)} placeholder='{"type": "bundle", "objects": [...]}' aria-label="STIX bundle JSON" />
                            <button className={btn('primary', 'md')} disabled={!bundle.trim()} onClick={() => void upload()}>Upload</button>
                        </div>
                    </div>
                )}
            </div>
        </>
    );
}
