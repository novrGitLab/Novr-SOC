'use client';

// Scan configuration, scheduling and operations: approved scopes (authorization references, validity), scan jobs with
// their origin and per-target progress, recurring schedules (disabled by default), and the VMS workers. What a scope may
// name depends on the installation (local test targets in development; bounded private or explicitly approved ranges in
// production, held to the organization's scan policy); nothing is scanned unless the installation enables scanning.
import { activityName } from '@/foundation/ui/names';
import { useCallback, useState, type FormEvent } from 'react';
import { ScanSearch } from 'lucide-react';
import { PageHeader, Tag, btn } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import Link from 'next/link';
import { onboardingApi, vmsxApi } from '@/foundation/api/modules';
import { newIdempotencyKey } from '@/foundation/api/paths';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Field, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { StateTag, selectCls, useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { useOpenParam } from '@/components/features/vms/kit';
import { ScanDetail } from './ScanDetail';
import { ScanWizard } from './ScanWizard';
import { VaultPanel, useScanCredentials } from './VaultPanel';

type Activity = 'vuln_openvas' | 'ports' | 'discovery' | 'vuln_nuclei';

export default function ScansPage() {
    const [wizard, setWizard] = useState(false);
    const [open, setOpen] = useOpenParam('scan');
    const { orgId, can } = useSession();
    const requests = useResource(useCallback(() => onboardingApi.deviceRequests(orgId), [orgId]));
    const status = useResource(useCallback(() => vmsxApi.status(orgId), [orgId]));
    const scopes = useResource(useCallback(() => vmsxApi.scopes(orgId), [orgId]));
    const scans = useResource(useCallback(() => vmsxApi.scans(orgId), [orgId]));
    const schedules = useResource(useCallback(() => vmsxApi.schedules(orgId), [orgId]));
    const [scope, setScope] = useState({ kind: 'domain' as 'ip' | 'cidr' | 'domain', value: '', ref: '', days: 30 });
    const [scan, setScan] = useState({ scopeId: '', targets: '', activity: 'vuln_openvas' as Activity, credentialId: '' });
    const creds = useScanCredentials();
    const [sch, setSch] = useState({ scopeId: '', name: '', targets: '', activity: 'vuln_openvas' as Activity, cadence: 'weekly' as 'daily' | 'weekly' | 'monthly' });
    const act = useAction();
    const all = () => { scopes.reload(); scans.reload(); schedules.reload(); };

    async function addScope(e: FormEvent) {
        e.preventDefault();
        if (await act.run(() => vmsxApi.createScope(orgId, { entry: { kind: scope.kind, value: scope.value.trim(), site_id: null }, allowed_activities: ['vuln_openvas', 'ports'],
            authorization_reference: scope.ref.trim(), valid_days: scope.days }), 'Scope approved.')) all();
    }
    async function requestScan(e: FormEvent) {
        e.preventDefault();
        if (await act.run(() => vmsxApi.createScan(orgId, { idempotency_key: newIdempotencyKey('scan'), scope_id: scan.scopeId, activity: scan.activity,
            targets: scan.targets.split(',').map((t) => t.trim()).filter(Boolean), profile: 'standard',
            ...(scan.activity === 'vuln_openvas' && scan.credentialId ? { credential_id: scan.credentialId } : {}) }), 'Scan queued. NovrVMS claims it on its next cycle.')) scans.reload();
    }
    async function addSchedule(e: FormEvent) {
        e.preventDefault();
        if (await act.run(() => vmsxApi.createSchedule(orgId, { scope_id: sch.scopeId, name: sch.name.trim(), activity: sch.activity, cadence: sch.cadence, enabled: false,
            targets: sch.targets.split(',').map((t) => t.trim()).filter(Boolean) }), 'Schedule saved (disabled).')) schedules.reload();
    }
    const scopeOpts = (scopes.data?.items ?? []).map((s) => <option key={s.id} value={s.id}>{s.entry.value}</option>);

    return (
        <>
            {wizard && <ScanWizard onClose={() => setWizard(false)} onDone={() => all()} />}
            <PageHeader title="Scans and schedules" icon={ScanSearch}
                actions={can('vms:scan') ? <button className={btn('primary')} onClick={() => setWizard(true)} data-testid="scan-wizard-open">Request a scan</button> : undefined}
                description="Select assets, choose a method (network, credential-based, or agent-assisted from the NovrAgent inventory, which needs no scan), verify authorization, then start or schedule and review findings. Scans run only inside an approved scope and the organization's scan policy; scope is re-checked at request, claim and for every result." />
            {status.data && <p className="text-xs flex items-center gap-2" data-testid="vms-scanning"><StatusPill tone={status.data.scanning === 'enabled' ? 'warning' : 'neutral'} label={`Scanning ${status.data.scanning}`} /> {status.data.reason}</p>}
            {act.notice}
            <p className="text-xs text-foreground-muted">Agent-assisted assessment: the vulnerability inventory of each NovrAgent is imported as findings at every endpoint sync (source wazuh_agent), without scanning.</p>
            <Loaded title="Device assessment requests" data={requests.data} error={requests.error} reload={requests.reload}>
                {(d) => <DataTable rows={d.items} rowKey={(x) => x.ticket_id} empty="No device assessments requested." columns={[
                    { key: 'device', header: 'Device', render: x => x.agent_id
                        ? <Link className="underline" href={`/app/endpoints/${x.agent_id}`}>{x.hostname}</Link> : 'Awaiting enrollment' },
                    { key: 'asset', header: 'Inventory', render: x => x.asset_id
                        ? <Link className="underline" href={`/app/assets/${x.asset_id}`}>{fmt(x.inventory_at)}</Link> : 'Awaiting sync' },
                    { key: 'scan', header: 'First vulnerability scan', render: x => x.scan_id
                        ? <button className="underline" onClick={() => setOpen(x.scan_id!)}>{fmt(x.completed_at)}</button>
                        : 'Awaiting scanner evidence' },
                ]} />}
            </Loaded>
            <VaultPanel />
            <div className="grid gap-5 lg:grid-cols-2">
                <Loaded title="Approved scopes" data={scopes.data} error={scopes.error} reload={scopes.reload}>
                    {(d) => (
                        <>
                            <DataTable testid="vms-scopes" rows={d.items} rowKey={(s) => s.id} empty="No scope approved." columns={[
                                { key: 'v', header: 'Scope', render: (s) => <span><Tag>{s.entry.kind}</Tag> <span className="font-mono">{s.entry.value}</span></span> },
                                { key: 'a', header: 'Activities', render: (s) => <span className="text-xs">{s.allowed_activities.map(activityName).join(', ')}</span> },
                                { key: 'r', header: 'Authorization', render: (s) => <span className="text-xs">{s.authorization_reference} · until {fmt(s.valid_until)}</span> },
                            ]} />
                            {can('vms:scope') && (
                                <form onSubmit={addScope} className="mt-3 flex flex-wrap items-end gap-2">
                                    <Field label="Kind"><select className={selectCls} value={scope.kind} onChange={(e) => setScope({ ...scope, kind: e.target.value as 'ip' | 'cidr' | 'domain' })}><option value="domain">domain</option><option value="ip">ip</option><option value="cidr">range (CIDR)</option></select></Field>
                                    <Field label="Address, range or name"><TextInput required value={scope.value} placeholder="10.20.0.0/24 · app.example.com · lab.alpha.test" onChange={(e) => setScope({ ...scope, value: e.target.value })} /></Field>
                                    <Field label="Authorization reference"><TextInput required minLength={3} value={scope.ref} onChange={(e) => setScope({ ...scope, ref: e.target.value })} /></Field>
                                    <Field label="Valid (days)"><TextInput type="number" min={1} max={365} value={scope.days} onChange={(e) => setScope({ ...scope, days: Number(e.target.value) })} /></Field>
                                    <button className={btn('primary')} type="submit" disabled={act.busy}>Approve scope</button>
                                </form>
                            )}
                        </>
                    )}
                </Loaded>
                <Loaded title="Scan operations and history" data={scans.data} error={scans.error} reload={scans.reload}>
                    {(d) => (
                        <>
                            <DataTable testid="vms-scans" rows={d.items} rowKey={(s) => s.id} empty="No scan requested." columns={[
                                { key: 't', header: 'Targets', render: (s) => <button className="text-left font-mono text-xs underline decoration-dotted wrap-any"
                                    data-testid="scan-open" onClick={() => setOpen(s.id)}>{s.targets.join(', ')}</button> },
                                { key: 'a', header: 'Activity', render: (s) => <Tag>{activityName(s.activity)}</Tag> },
                                { key: 's', header: 'State', render: (s) => <span className="text-xs"><StateTag state={s.state} />{s.error ? ` (${s.error})` : ''}
                                    <span className="block text-foreground-muted">{s.origin}{typeof s.progress?.targets_reported === 'number' ? ` · ${String(s.progress.targets_reported)}/${String(s.progress.targets_total ?? s.targets.length)} target(s) reported` : ''}</span></span> },
                                { key: 'w', header: 'Requested / finished', render: (s) => <span className="text-xs">{fmt(s.created_at)}<span className="block text-foreground-muted">{fmt(s.finished_at)}</span></span> },
                            ]} />
                            {can('vms:scan') && (scopes.data?.items.length ?? 0) > 0 && (
                                <form onSubmit={requestScan} className="mt-3 flex flex-wrap items-end gap-2">
                                    <Field label="Scope"><select className={selectCls} required value={scan.scopeId} onChange={(e) => setScan({ ...scan, scopeId: e.target.value })}><option value="">Choose…</option>{scopeOpts}</select></Field>
                                    <Field label="Targets (comma separated)"><TextInput required value={scan.targets} onChange={(e) => setScan({ ...scan, targets: e.target.value })} /></Field>
                                    <Field label="Activity"><select className={selectCls} value={scan.activity} onChange={(e) => setScan({ ...scan, activity: e.target.value as Activity })}>
                                        <option value="vuln_openvas">{activityName('vuln_openvas')}</option><option value="ports">{activityName('ports')}</option></select></Field>
                                    {scan.activity === 'vuln_openvas' && <Field label="Method"><select className={selectCls} value={scan.credentialId} onChange={(e) => setScan({ ...scan, credentialId: e.target.value })}>
                                        <option value="">Network (unauthenticated)</option>
                                        {(creds.data?.items ?? []).filter((c) => c.purpose === 'vms_scan' && !c.revoked_at).map((c) =>
                                            <option key={c.id} value={c.id}>Credential-based: {c.name} ({c.kind})</option>)}</select></Field>}
                                    <button className={btn('primary')} type="submit" disabled={act.busy}>Request scan</button>
                                </form>
                            )}
                        </>
                    )}
                </Loaded>
            </div>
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
