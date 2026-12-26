'use client';

// Intelligence sources: the organization's catalogue of feeds (provider, runner, enabled state, credential REFERENCE,
// polling, licence, health and ingestion history). Credential values never reach this page or the API: the runner (edge
// feeder on Server 1, or the jobs worker) reads them from the file or vault entry named here. A source is disabled until
// an operator enables it; a disabled source is refused at delivery.
import { useCallback, useState, type FormEvent } from 'react';
import { Radio } from 'lucide-react';
import { Drawer, EmptyState, PageHeader, Tag, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { intelApi } from '@/foundation/api/modules';
import { insightsApi } from '../api';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Field, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { StateTag, selectCls, useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';

type Source = Schemas['SourceView'];
type Upsert = Schemas['SourceUpsert'];
const STATE_TONE: Record<Source['state'], string> = { disabled: 'unknown', configuration_required: 'pending', never_run: 'not_run', healthy: 'ok',
    stale: 'degraded', failing: 'failing' };
const PROVIDERS: Upsert['provider'][] = ['cisa_kev_epss', 'cisa_kev', 'first_epss', 'abusech_feodo', 'abusech_threatfox', 'abusech_urlhaus', 'nvd', 'taxii',
    'misp', 'stix_upload', 'manual', 'other'];

const toUpsert = (s: Source): Upsert => ({ name: s.name, title: s.title, provider: s.provider, kind: s.kind, runner: s.runner, enabled: s.enabled,
    auth_mode: s.auth_mode, auth_ref: s.auth_ref, licence_note: s.licence_note, poll_interval_minutes: s.poll_interval_minutes, config: s.config });

function SourceDrawer({ id, onClose }: { id: string; onClose: () => void }) {
    const { orgId, can } = useSession();
    const data = useResource(useCallback(() => intelApi.sourceRuns(orgId, id), [orgId, id]));
    const act = useAction();
    const s = data.data?.source;
    async function save(patch: Partial<Upsert>) {
        if (!s) return;
        if (await act.run(() => intelApi.updateSource(orgId, id, { ...toUpsert(s), ...patch }), 'Source updated.')) data.reload();
    }
    return (
        <Drawer open onClose={onClose} title={s?.title || s?.name || 'Source'} subtitle={s ? `${s.provider} · ${s.runner.replace('_', ' ')}` : undefined}>
            {!s ? <p className="text-sm text-foreground-muted">{data.error ? 'The source could not be loaded.' : 'Loading…'}</p> : (
                <div className="space-y-4 text-sm">
                    <p className="flex flex-wrap gap-2 items-center"><StateTag state={STATE_TONE[s.state]} label={s.state.replace(/_/g, ' ')} />
                        <span className="text-xs text-foreground-muted">{s.state_reason}</span></p>
                    <dl className="grid grid-cols-[10rem_1fr] gap-y-1 text-xs">
                        <dt className="text-foreground-muted">Credential</dt><dd>{s.auth_mode === 'none' ? 'none needed' : <>{s.auth_mode}: <span className="font-mono">{s.auth_ref}</span> (reference only; the value is held by the runner)</>}</dd>
                        <dt className="text-foreground-muted">Polling</dt><dd>{s.poll_interval_minutes ? `every ${s.poll_interval_minutes} min` : 'on delivery / manual'}</dd>
                        <dt className="text-foreground-muted">Licence</dt><dd>{s.licence_note || '—'}</dd>
                        <dt className="text-foreground-muted">Last attempt</dt><dd>{fmt(s.last_attempt_at)}</dd>
                        <dt className="text-foreground-muted">Last success</dt><dd>{fmt(s.last_success_at)}</dd>
                        <dt className="text-foreground-muted">Last error</dt><dd>{s.last_error_code ? <><Tag>{s.last_error_code}</Tag> {s.last_error}</> : '—'}</dd>
                        <dt className="text-foreground-muted">Indicators</dt><dd>{s.indicators_active} active of {s.indicators_total}</dd>
                        <dt className="text-foreground-muted">Advisories</dt><dd>{s.advisories_total}</dd>
                        <dt className="text-foreground-muted">Cursor</dt><dd className="font-mono break-all">{Object.keys(s.cursor).length ? JSON.stringify(s.cursor) : '—'}</dd>
                        <dt className="text-foreground-muted">Configuration</dt><dd className="font-mono break-all">{Object.keys(s.config).length ? JSON.stringify(s.config) : '—'}</dd>
                        <dt className="text-foreground-muted">Registered by</dt><dd>{s.registered_by || '—'}</dd>
                    </dl>
                    {can('intel:manage') && (
                        <div className="flex flex-wrap gap-2">
                            <button className={btn(s.enabled ? 'secondary' : 'primary')} disabled={act.busy} onClick={() => save({ enabled: !s.enabled })}>{s.enabled ? 'Disable' : 'Enable'}</button>
                            <button className={btn('secondary')} disabled={act.busy || !s.enabled || s.runner === 'manual'}
                                onClick={async () => { if (await act.run(() => intelApi.retrySource(orgId, id), 'The runner will try again at its next cycle.')) data.reload(); }}>Request retry</button>
                        </div>
                    )}
                    {act.notice}
                    <div><p className="text-xs font-semibold">Ingestion history</p>
                        <DataTable rows={data.data?.runs ?? []} rowKey={(r) => r.id} empty="No attempt recorded." columns={[
                            { key: 't', header: 'When', render: (r) => <span className="text-xs">{fmt(r.received_at)}</span> },
                            { key: 'o', header: 'Outcome', render: (r) => <StateTag state={r.outcome === 'succeeded' ? 'succeeded' : r.outcome} label={r.error_code ? `${r.outcome} · ${r.error_code}` : r.outcome} /> },
                            { key: 'n', header: 'Objects', render: (r) => <span className="text-xs">{r.objects_stored} / {r.objects_received}</span> },
                            { key: 'i', header: 'Indicators', render: (r) => r.indicators_imported },
                            { key: 'x', header: 'Rejected', render: (r) => r.rejected },
                        ]} /></div>
                </div>
            )}
        </Drawer>
    );
}

const OUTCOME_TEXT: Record<string, string> = { hit: 'Hit', no_hit: 'No hit (not proof of safety)', timeout: 'Timed out', unavailable: 'Provider unavailable',
    rate_limited: 'Rate limited', not_enabled: 'Not enabled for this organization', not_configured: 'No credential on this installation' };

/** External reputation lookups: off until a manager records consent, and only with a credential on the host. */
function Enrichment() {
    const { orgId, can } = useSession();
    const providers = useResource(useCallback(() => insightsApi.enrichmentProviders(orgId), [orgId]));
    const act = useAction();
    const [q, setQ] = useState<{ type: Schemas['EnrichRequest']['type']; value: string }>({ type: 'ipv4', value: '' });
    const [res, setRes] = useState<Schemas['EnrichmentResponse'] | null>(null);
    return (
        <Card>
            <SectionTitle title="Enrichment providers" hint="A lookup sends the observable to a third party. A provider is off until your organization records consent, and needs a credential on the server." />
            {act.notice}
            <Loaded title="Providers" data={providers.data} error={providers.error} reload={providers.reload} testid="enrichment-providers">
                {(d) => <DataTable rows={d.items} rowKey={(x) => x.provider} columns={[
                    { key: 'p', header: 'Provider', render: (x) => <span><strong>{x.label}</strong><span className="block text-[11px] text-foreground-muted max-w-sm break-words">{x.note}</span></span> },
                    { key: 's', header: 'Receives', render: (x) => <span className="text-xs">{x.sends || '—'}</span> },
                    { key: 'st', header: 'State', render: (x) => <Tag>{x.state.replace(/_/g, ' ')}</Tag> },
                    { key: 'a', header: '', render: (x) => x.state === 'not_implemented' || !can('intel:manage') ? null
                        : <button className={btn('ghost')} onClick={() => {
                            const enable = !x.consented;
                            const note = enable ? window.prompt(`Record who approved sending ${x.sends} to ${x.label}, and on what basis:`) ?? '' : '';
                            if (enable && note.trim().length < 10) return;
                            void act.run(() => insightsApi.setConsent(orgId, x.provider, { enabled: enable, consent_note: note.trim() }), enable ? 'Consent recorded.' : 'Consent withdrawn.').then(() => providers.reload());
                        }}>{x.consented ? 'Withdraw consent' : 'Record consent'}</button> },
                ]} />}
            </Loaded>
            <form className="mt-3 flex flex-wrap items-end gap-2 text-xs" onSubmit={(e) => { e.preventDefault(); void act.run(() => insightsApi.enrich(orgId, { ...q, refresh: false })).then((r) => r && setRes(r)); }}>
                <Field label="Type"><select className={selectCls} value={q.type} onChange={(e) => setQ({ ...q, type: e.target.value as typeof q.type })}>
                    {['ipv4', 'ipv6', 'domain', 'url', 'sha256'].map((k) => <option key={k}>{k}</option>)}</select></Field>
                <Field label="Observable"><TextInput required value={q.value} onChange={(e) => setQ({ ...q, value: e.target.value })} /></Field>
                <button className={btn('secondary')} disabled={act.busy}>Look up</button>
            </form>
            {res && <ul className="mt-2 text-xs space-y-1" data-testid="enrichment-results">{res.results.map((r) => (
                <li key={r.provider} className="break-words"><strong>{r.label}</strong>: {OUTCOME_TEXT[r.outcome] ?? r.outcome}{r.verdict !== 'unknown' ? ` · ${r.verdict}` : ''}{r.score != null ? ` (${r.score})` : ''}{r.cached ? ' · stored result' : ''}</li>))}
                <li className="text-foreground-muted">{res.note}</li></ul>}
        </Card>
    );
}

export default function SourcesPage() {
    const { orgId, can } = useSession();
    const list = useResource(useCallback(() => intelApi.sources(orgId), [orgId]));
    const [open, setOpen] = useState<string | null>(null);
    const [f, setF] = useState<Upsert>({ name: '', title: '', provider: 'taxii', kind: 'stix', runner: 'edge_feeder', enabled: false, auth_mode: 'none',
        auth_ref: '', licence_note: '', poll_interval_minutes: 60, config: {} });
    const act = useAction();
    async function create(e: FormEvent) {
        e.preventDefault();
        if (await act.run(() => intelApi.createSource(orgId, { ...f, auth_ref: f.auth_mode === 'none' ? '' : f.auth_ref.trim() }), 'Source registered (disabled until you enable it).')) {
            list.reload(); setF({ ...f, name: '', title: '', auth_ref: '' });
        }
    }
    return (
        <>
            <PageHeader title="Intelligence sources" icon={Radio}
                description="Every feed of this organization: provider, runner, whether it is enabled, the credential reference (never the value), licence, health and ingestion history. A source is off until an operator enables it." />
            {act.notice}
            <Loaded title="Source catalogue" data={list.data} error={list.error} reload={list.reload} testid="ti-sources">
                {(d) => d.items.length === 0 ? <EmptyState title="No source catalogued" body="Sources appear here when an operator registers one, or when the edge feeder or the CVE sync first delivers for this organization." />
                    : <DataTable rows={d.items} rowKey={(s) => s.id} columns={[
                        { key: 'n', header: 'Source', render: (s: Source) => <button className="text-left" onClick={() => setOpen(s.id)}><strong className="text-purple">{s.title || s.name}</strong>
                            <span className="block text-[11px] text-foreground-muted font-mono">{s.name}</span></button> },
                        { key: 'p', header: 'Provider', render: (s: Source) => <span className="text-xs">{s.provider} · {s.kind}</span> },
                        { key: 's', header: 'State', render: (s: Source) => <StateTag state={STATE_TONE[s.state]} label={s.state.replace(/_/g, ' ')} /> },
                        { key: 'l', header: 'Last success', render: (s: Source) => <span className="text-xs">{fmt(s.last_success_at)}</span> },
                        { key: 'i', header: 'Indicators', render: (s: Source) => <span className="text-xs">{s.indicators_active} / {s.indicators_total}</span> },
                        { key: 'e', header: 'Last error', render: (s: Source) => (s.last_error_code ? <Tag>{s.last_error_code}</Tag> : '—') },
                    ]} />}
            </Loaded>
            {can('intel:manage') && (
                <Card>
                    <SectionTitle title="Register a source" hint="NovrSOC operators only; credentials stay with the runner" />
                    <form onSubmit={create} className="mt-3 grid sm:grid-cols-3 gap-2 items-end text-xs">
                        <Field label="Name (as the runner delivers it)"><TextInput required pattern="[a-z0-9][a-z0-9_.\-]{1,59}" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
                        <Field label="Title"><TextInput value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} /></Field>
                        <Field label="Provider"><select className={selectCls} value={f.provider} onChange={(e) => setF({ ...f, provider: e.target.value as Upsert['provider'] })}>
                            {PROVIDERS.map((p) => <option key={p}>{p}</option>)}</select></Field>
                        <Field label="Kind"><select className={selectCls} value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value as Upsert['kind'] })}>
                            {['stix', 'indicators', 'cves', 'advisories', 'mixed'].map((k) => <option key={k}>{k}</option>)}</select></Field>
                        <Field label="Runner"><select className={selectCls} value={f.runner} onChange={(e) => setF({ ...f, runner: e.target.value as Upsert['runner'] })}>
                            {['edge_feeder', 'jobs_worker', 'manual'].map((k) => <option key={k}>{k}</option>)}</select></Field>
                        <Field label="Credential"><select className={selectCls} value={f.auth_mode} onChange={(e) => setF({ ...f, auth_mode: e.target.value as Upsert['auth_mode'] })}>
                            {['none', 'api_key_file', 'basic_file', 'vault'].map((k) => <option key={k}>{k}</option>)}</select></Field>
                        <Field label="Credential reference (file path, variable name or vault:id)"><TextInput disabled={f.auth_mode === 'none'} value={f.auth_ref} onChange={(e) => setF({ ...f, auth_ref: e.target.value })} /></Field>
                        <Field label="Polling (minutes, 0 = on delivery)"><TextInput type="number" min={0} max={10080} value={f.poll_interval_minutes} onChange={(e) => setF({ ...f, poll_interval_minutes: Number(e.target.value) })} /></Field>
                        <Field label="Licence note"><TextInput value={f.licence_note} onChange={(e) => setF({ ...f, licence_note: e.target.value })} /></Field>
                        <button className={`${btn('primary', 'md')} w-fit`} disabled={act.busy}>Register (disabled)</button>
                    </form>
                </Card>
            )}
            <Enrichment />
            {open && <SourceDrawer id={open} onClose={() => { setOpen(null); list.reload(); }} />}
        </>
    );
}
