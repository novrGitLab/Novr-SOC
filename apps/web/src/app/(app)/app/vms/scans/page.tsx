'use client';

// Network assessments (Greenbone): one standing scanning authorization per organization, then pick assets or addresses and a profile.
// Protected networks, rate limits, scan windows and the audit trail still apply to every scan; explicit scopes remain only for
// public addresses and recurring schedules (Advanced).
import { activityName, assessmentProfileName } from '@/foundation/ui/names';
import { useCallback, useState, type FormEvent } from 'react';
import { ScanSearch } from 'lucide-react';
import { PageHeader, Tag, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle } from '@/components/features/vms/ui';
import { StatusPill } from '@/components/features/vms/ui';
import { assetsApi, vlmApi, vmsxApi } from '@/foundation/api/modules';
import { newIdempotencyKey } from '@/foundation/api/paths';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Field, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { StateTag, selectCls, useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { useOpenParam } from '@/components/features/vms/kit';
import { ScanDetail } from './ScanDetail';
import { NewScan } from '../_vlm/NewScan';
import { RunsTable } from '../_vlm/RunsPanel';
import { VaultPanel, useScanCredentials } from './VaultPanel';

type Activity = 'vuln_openvas';

export default function ScansPage() {
    const [open, setOpen] = useOpenParam('scan');
    const { orgId, can } = useSession();
    const status = useResource(useCallback(() => vmsxApi.status(orgId), [orgId]));
    const policy = useResource(useCallback(() => vmsxApi.policy(orgId), [orgId]));
    const assets = useResource(useCallback(() => assetsApi.list(orgId, { kind: 'host', limit: 500 }), [orgId]));
    const scopes = useResource(useCallback(() => vmsxApi.scopes(orgId), [orgId]));
    const scans = useResource(useCallback(() => vmsxApi.scans(orgId), [orgId]));
    const schedules = useResource(useCallback(() => vmsxApi.schedules(orgId), [orgId]));
    const [auth, setAuth] = useState({ ref: '', confirm: false });
    const [run, setRun] = useState({ assetIds: [] as string[], targets: '', profile: 'standard' as 'discovery' | 'standard' | 'full' });
    const [scope, setScope] = useState({ kind: 'domain' as 'ip' | 'cidr' | 'domain', value: '', ref: '', days: 30 });
    const [sch, setSch] = useState({ scopeId: '', name: '', targets: '', activity: 'vuln_openvas' as Activity, cadence: 'weekly' as 'daily' | 'weekly' | 'monthly' });
    const runs = useResource(useCallback(() => vlmApi.runs(orgId), [orgId]));
    const creds = useScanCredentials();
    const act = useAction();
    const all = () => { policy.reload(); scopes.reload(); scans.reload(); schedules.reload(); };
    const standing = policy.data?.standing_active ?? false;

    async function grant(e: FormEvent) {
        e.preventDefault();
        if (await act.run(() => vmsxApi.grantAuthorization(orgId, { authorization_reference: auth.ref.trim(), confirm_ownership: true, valid_days: 365 }),
            'Standing authorization recorded. Private networks of your assets can now be assessed without per-scan approval.')) all();
    }
    async function runAssessment(e: FormEvent) {
        e.preventDefault();
        const r = await act.run(() => vmsxApi.createAssessment(orgId, { idempotency_key: newIdempotencyKey('assess'), asset_ids: run.assetIds,
            targets: run.targets.split(/[,\s]+/).map((t) => t.trim()).filter(Boolean), profile: run.profile }),
            (x) => `${x.scans.length} assessment(s) queued${x.refused.length ? `; ${x.refused.length} target(s) refused: ${x.refused.slice(0, 3).map((f) => `${f.target} (${f.reason})`).join('; ')}` : ''}.`);
        if (r) { setRun({ ...run, assetIds: [], targets: '' }); all(); }
    }
    async function addScope(e: FormEvent) {
        e.preventDefault();
        if (await act.run(() => vmsxApi.createScope(orgId, { entry: { kind: scope.kind, value: scope.value.trim(), site_id: null }, allowed_activities: ['vuln_openvas'],
            authorization_reference: scope.ref.trim(), valid_days: scope.days }), 'Scope approved.')) all();
    }
    async function addSchedule(e: FormEvent) {
        e.preventDefault();
        if (await act.run(() => vmsxApi.createSchedule(orgId, { scope_id: sch.scopeId, name: sch.name.trim(), activity: sch.activity, cadence: sch.cadence, enabled: false,
            targets: sch.targets.split(',').map((t) => t.trim()).filter(Boolean) }), 'Schedule saved (disabled).')) schedules.reload();
    }
    const scopeOpts = (scopes.data?.items ?? []).map((s) => <option key={s.id} value={s.id}>{s.entry.value}</option>);

    return (
        <>
            <PageHeader title="Network assessments" icon={ScanSearch}
                description="Greenbone assessments of your network: hosts, open ports, services and vulnerabilities. One standing authorization covers your private networks; protected networks, rate limits, scan windows and the audit trail still apply to every scan." />
            {status.data && <p className="text-xs flex items-center gap-2" data-testid="vms-scanning"><StatusPill tone={status.data.scanning === 'enabled' ? 'warning' : 'neutral'} label={`Scanning ${status.data.scanning}`} /> {status.data.reason}</p>}
            {act.notice}
            <NewScan />
            <Loaded title="Scan runs" hint="Profile-based runs, newest first" data={runs.data} error={runs.error} reload={runs.reload} testid="vlm-runs-panel">
                {(d) => <RunsTable runs={d.items} />}
            </Loaded>
            <Loaded title="Scanning authorization" data={policy.data} error={policy.error} reload={policy.reload} testid="vms-authorization">
                {(p) => p.standing_active ? (
                    <div className="text-sm flex flex-wrap items-center gap-3">
                        <StatusPill tone="good" label="Standing authorization active" />
                        <span className="text-xs">Reference: {p.authorization_reference} · granted {fmt(p.standing_authorized_at)} by {p.standing_authorized_by_label ?? 'an administrator'} · valid until {fmt(p.standing_valid_until)}</span>
                        {can('vms:scope') && <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => vmsxApi.revokeAuthorization(orgId), 'Authorization withdrawn: standing scopes expired.').then(all)}>Withdraw</button>}
                    </div>
                ) : can('vms:scope') ? (
                    <form onSubmit={grant} className="flex flex-wrap items-end gap-3">
                        <p className="text-xs text-foreground-muted basis-full">Without a standing authorization nothing is scanned. Granting it attests that your organization owns, or may assess, its private networks. Public addresses still need an explicit scope under Advanced.</p>
                        <Field label="Authorization reference"><TextInput required minLength={3} maxLength={200} value={auth.ref} placeholder="Ticket, contract or policy id" onChange={(e) => setAuth({ ...auth, ref: e.target.value })} /></Field>
                        <label className="text-xs flex items-center gap-2"><input type="checkbox" checked={auth.confirm} onChange={(e) => setAuth({ ...auth, confirm: e.target.checked })} /> I confirm ownership of these networks</label>
                        <button className={btn('primary')} type="submit" disabled={act.busy || !auth.confirm}>Grant authorization</button>
                    </form>
                ) : <p className="text-xs text-foreground-muted">An administrator with the scan-scope permission must grant the organization&apos;s standing authorization before assessments can run.</p>}
            </Loaded>
            {can('vms:scan') && (
                <Card>
                    <SectionTitle title="Run an assessment" hint="Pick assets and/or addresses; the safe default profile is chosen for you" />
                    <form onSubmit={runAssessment} className="mt-3 grid gap-3 md:grid-cols-3 items-end" data-testid="assessment-form">
                        <Field label="Assets (hold Ctrl to select several)">
                            <select multiple className={`${selectCls} h-28`} value={run.assetIds} onChange={(e) => setRun({ ...run, assetIds: Array.from(e.target.selectedOptions).map((o) => o.value) })}>
                                {(assets.data?.items ?? []).filter((a) => a.primary_ip).map((a) => <option key={a.id} value={a.id}>{a.display_name} · {a.primary_ip}</option>)}</select></Field>
                        <Field label="Addresses (comma or space separated)"><TextInput value={run.targets} placeholder="10.0.0.5 10.0.0.9" onChange={(e) => setRun({ ...run, targets: e.target.value })} /></Field>
                        <div className="space-y-2">
                            <Field label="Profile"><select className={selectCls} value={run.profile} onChange={(e) => setRun({ ...run, profile: e.target.value as typeof run.profile })}>
                                <option value="standard">{assessmentProfileName('standard')}</option><option value="discovery">{assessmentProfileName('discovery')}</option>
                                {can('vms:scope') && <option value="full">{assessmentProfileName('full')}</option>}</select></Field>
                            <button className={btn('primary')} type="submit" disabled={act.busy || !standing || (run.assetIds.length === 0 && !run.targets.trim())}>Run assessment</button>
                        </div>
                    </form>
                    {!standing && <p className="mt-2 text-xs text-foreground-muted">Grant the standing authorization above to enable assessments.</p>}
                </Card>
            )}
            <Loaded title="Assessments" hint="Newest first; open one for per-target progress, stages and results" data={scans.data} error={scans.error} reload={scans.reload}>
                {(d) => <DataTable testid="vms-scans" rows={d.items} rowKey={(s) => s.id} empty="No assessment has run yet." columns={[
                    { key: 't', header: 'Targets', render: (s) => <button className="text-left font-mono text-xs underline decoration-dotted wrap-any"
                        data-testid="scan-open" onClick={() => setOpen(s.id)}>{s.targets.slice(0, 4).join(', ')}{s.targets.length > 4 ? ` +${s.targets.length - 4}` : ''}</button> },
                    { key: 'a', header: 'Type', className: 'hidden md:table-cell', render: (s) => <Tag>{activityName(s.activity)}</Tag> },
                    { key: 's', header: 'State', render: (s) => <span className="text-xs"><StateTag state={s.state} />{s.error ? ` (${s.error})` : ''}
                        <span className="block text-foreground-muted">{s.origin}{typeof s.progress?.targets_reported === 'number' ? ` · ${String(s.progress.targets_reported)}/${String(s.progress.targets_total ?? s.targets.length)} reported` : ''}</span></span> },
                    { key: 'w', header: 'Requested / finished', className: 'hidden md:table-cell', render: (s) => <span className="text-xs">{fmt(s.created_at)}<span className="block text-foreground-muted">{fmt(s.finished_at)}</span></span> },
                ]} />}
            </Loaded>
            <VaultPanel />
            <details className="rounded-xl border border-border p-3" data-testid="vms-advanced">
                <summary className="cursor-pointer font-semibold text-sm">Advanced: explicit scopes for public addresses, credential-based scans</summary>
                <div className="mt-3 space-y-4">
                    <Loaded title="Explicit scopes" hint="Standing scopes (maintained by the platform) and scopes approved by hand" data={scopes.data} error={scopes.error} reload={scopes.reload}>
                        {(d) => (
                            <>
                                <DataTable testid="vms-scopes" rows={d.items} rowKey={(s) => s.id} empty="No scope." columns={[
                                    { key: 'v', header: 'Scope', render: (s) => <span><Tag>{s.entry.kind}</Tag> <span className="font-mono break-all">{s.entry.value}</span></span> },
                                    { key: 'r', header: 'Authorization', render: (s) => <span className="text-xs">{s.authorization_reference} · until {fmt(s.valid_until)}</span> },
                                ]} />
                                {can('vms:scope') && (
                                    <form onSubmit={addScope} className="mt-3 flex flex-wrap items-end gap-2">
                                        <Field label="Kind"><select className={selectCls} value={scope.kind} onChange={(e) => setScope({ ...scope, kind: e.target.value as 'ip' | 'cidr' | 'domain' })}><option value="domain">domain</option><option value="ip">ip</option><option value="cidr">range (CIDR)</option></select></Field>
                                        <Field label="Address, range or name"><TextInput required value={scope.value} placeholder="203.0.113.0/28 · app.example.com" onChange={(e) => setScope({ ...scope, value: e.target.value })} /></Field>
                                        <Field label="Authorization reference"><TextInput required minLength={3} value={scope.ref} onChange={(e) => setScope({ ...scope, ref: e.target.value })} /></Field>
                                        <Field label="Valid (days)"><TextInput type="number" min={1} max={365} value={scope.days} onChange={(e) => setScope({ ...scope, days: Number(e.target.value) })} /></Field>
                                        <button className={btn('primary')} type="submit" disabled={act.busy}>Approve scope</button>
                                    </form>
                                )}
                            </>
                        )}
                    </Loaded>
                    <p className="text-xs text-foreground-muted">Credential-based scans pick a credential vault entry when you request a scan through the API ({(creds.data?.items ?? []).filter((c) => !c.revoked_at).length} credential(s) available).</p>
                </div>
            </details>
            <Loaded title="Schedules" hint="Recurring scans; a due schedule creates a job only where scanning is enabled" data={schedules.data} error={schedules.error} reload={schedules.reload} testid="vms-schedules">
                {(d) => (
                    <>
                        <DataTable rows={d.items} rowKey={(s) => s.id} empty="No schedules." columns={[
                            { key: 'n', header: 'Schedule', render: (s) => <span><strong>{s.name}</strong><span className="block text-[11px] text-foreground-muted">{s.cadence} · {s.activity} · {s.targets.join(', ')}</span></span> },
                            { key: 'x', header: 'What runs', render: (s) => <span className="text-xs">{s.execution}</span> },
                            { key: 'nx', header: 'Next run', render: (s) => <span className="text-xs">{fmt(s.next_run_at)}</span> },
                            { key: 'e', header: '', render: (s) => (can('vms:scope') ? <button className={btn('secondary')} disabled={act.busy}
                                onClick={() => void act.run(() => vmsxApi.toggleSchedule(orgId, s.id, !s.enabled), s.enabled ? 'Disabled.' : 'Enabled.').then(() => schedules.reload())}>{s.enabled ? 'Disable' : 'Enable'}</button>
                                : <StateTag state={s.enabled ? 'active' : 'draft'} label={s.enabled ? 'enabled' : 'disabled'} />) },
                        ]} />
                        {can('vms:scope') && (scopes.data?.items.length ?? 0) > 0 && (
                            <form onSubmit={addSchedule} className="mt-3 flex flex-wrap items-end gap-2">
                                <Field label="Name"><TextInput required minLength={3} value={sch.name} onChange={(e) => setSch({ ...sch, name: e.target.value })} /></Field>
                                <Field label="Scope"><select className={selectCls} required value={sch.scopeId} onChange={(e) => setSch({ ...sch, scopeId: e.target.value })}><option value="">Choose…</option>{scopeOpts}</select></Field>
                                <Field label="Targets"><TextInput required value={sch.targets} onChange={(e) => setSch({ ...sch, targets: e.target.value })} /></Field>
                                <Field label="Cadence"><select className={selectCls} value={sch.cadence} onChange={(e) => setSch({ ...sch, cadence: e.target.value as typeof sch.cadence })}>
                                    <option value="daily">daily</option><option value="weekly">weekly</option><option value="monthly">monthly</option></select></Field>
                                <button className={btn('primary')} type="submit" disabled={act.busy}>Save schedule</button>
                            </form>
                        )}
                    </>
                )}
            </Loaded>
            {status.data && status.data.workers.length > 0 && (
                <Loaded title="Scanner connectivity" hint="What each scanner can reach, as its own heartbeat declares it" data={status.data} error={null} testid="vms-connectivity">
                    {(s) => (
                        <div className="space-y-3 text-sm">
                            <ul className="space-y-2">{s.workers.map((w) => (
                                <li key={w.identity_name} className="rounded-xl border border-border p-3 min-w-0">
                                    <p className="flex flex-wrap items-center gap-2"><strong className="wrap-any">{w.identity_name}</strong>
                                        <StatusPill tone={w.stale ? 'critical' : w.state === 'ok' ? 'good' : 'warning'} label={w.stale ? 'not reporting' : w.state} />
                                        {w.engine && <Tag>{w.engine.replace('engine.', '')}</Tag>}<span className="text-[11px] text-foreground-muted">v{w.component_version} · {fmt(w.last_heartbeat_at)}</span></p>
                                    {w.engine_detail && <p className="text-[11px] text-foreground-muted mt-1 wrap-any">{w.engine_detail}</p>}
                                </li>))}</ul>
                            <details className="rounded-xl border border-border p-3">
                                <summary className="cursor-pointer font-semibold">Scanning a target: public or private</summary>
                                <ul className="mt-2 list-disc pl-5 space-y-1 text-[13px] text-foreground-muted">
                                    <li><strong>Public address:</strong> a scanner whose declared networks include it scans it, once the address is inside an approved scope and outside protected networks.</li>
                                    <li><strong>Private network:</strong> it needs a scanner with a route into that network: a WireGuard tunnel from the scanner host, or a NovrVMS scanner installed inside the network with its own organization-bound credential. A target outside every scanner&apos;s declared networks is reported <em>no route</em> and never probed.</li>
                                    <li><strong>Setting up a route</strong> is an administrator task on the scanner host (WireGuard peer, route, the scanner&apos;s declared networks), reviewed and audited outside the web application. NovrSOC never changes host networking from this page and never displays private keys.</li>
                                </ul>
                            </details>
                        </div>
                    )}
                </Loaded>
            )}
            {open && <ScanDetail scanId={open} onClose={() => setOpen(null)} onChanged={() => scans.reload()} />}
        </>
    );
}
