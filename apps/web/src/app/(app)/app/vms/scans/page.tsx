'use client';

// Network assessments (Vulnerability Assessment): pick assets or addresses and a profile. The organization's standing authorization,
// approved scope and scanner readiness are set up on Policies and engines; protected networks, rate limits, scan windows and the audit trail
// still apply to every scan.
import { activityName, assessmentProfileName, customerText } from '@/foundation/ui/names';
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
import Link from 'next/link';
import { ScanDetail } from './ScanDetail';
import { ScannerPanel } from '../_vlm/Authorization';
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
    const [run, setRun] = useState({ assetIds: [] as string[], targets: '', profile: 'standard' as 'discovery' | 'standard' | 'full' });
    const [sch, setSch] = useState({ scopeId: '', name: '', targets: '', activity: 'vuln_openvas' as Activity, cadence: 'weekly' as 'daily' | 'weekly' | 'monthly' });
    const runs = useResource(useCallback(() => vlmApi.runs(orgId), [orgId]));
    const creds = useScanCredentials();
    const act = useAction();
    const all = () => { policy.reload(); scopes.reload(); scans.reload(); schedules.reload(); };
    const standing = policy.data?.standing_active ?? false;

    async function runAssessment(e: FormEvent) {
        e.preventDefault();
        const r = await act.run(() => vmsxApi.createAssessment(orgId, { idempotency_key: newIdempotencyKey('assess'), asset_ids: run.assetIds,
            targets: run.targets.split(/[,\s]+/).map((t) => t.trim()).filter(Boolean), profile: run.profile }),
            (x) => `${x.scans.length} assessment(s) queued${x.refused.length ? `; ${x.refused.length} target(s) refused: ${x.refused.slice(0, 3).map((f) => `${f.target} (${f.reason})`).join('; ')}` : ''}.`);
        if (r) { setRun({ ...run, assetIds: [], targets: '' }); all(); }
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
                description="Vulnerability assessments of your network: hosts, open ports, services and vulnerabilities. Authorization, scope and readiness are managed on Policies and engines; protected networks, rate limits, scan windows and the audit trail still apply to every scan." />
            {status.data && <p className="text-xs flex items-center gap-2" data-testid="vms-scanning"><StatusPill tone={status.data.scanning === 'enabled' ? 'warning' : 'neutral'} label={`Scanning ${status.data.scanning}`} /> {customerText(status.data.reason)}</p>}
            {act.notice}
            <NewScan />
            <Loaded title="Scan runs" hint="Profile-based runs, newest first" data={runs.data} error={runs.error} reload={runs.reload} testid="vlm-runs-panel">
                {(d) => <RunsTable runs={d.items} />}
            </Loaded>
            <p className="text-xs flex flex-wrap items-center gap-2" data-testid="vms-authorization">
                <StatusPill tone={standing ? 'good' : 'warning'} label={standing ? 'Authorization active' : 'Authorization needed'} />
                <span className="text-foreground-muted">{standing ? `Valid until ${fmt(policy.data?.standing_valid_until)}. ` : 'Assessments run once the organization grants its standing authorization. '}
                    <Link href="/app/vms/policy" className="text-purple hover:underline">Open Policies and engines</Link></span>
            </p>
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
                    {!standing && <p className="mt-2 text-xs text-foreground-muted">Grant the standing authorization on Policies and engines to enable assessments of managed endpoints.</p>}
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
            <p className="text-xs text-foreground-muted" data-testid="vms-advanced">Explicit scopes for public addresses are approved on <Link href="/app/vms/policy" className="text-purple hover:underline">Policies and engines</Link>
                ({(creds.data?.items ?? []).filter((c) => !c.revoked_at).length} scan credential(s) available for authenticated assessments).</p>
            <Loaded title="Schedules" hint="Recurring scans; a due schedule creates a job only where scanning is enabled" data={schedules.data} error={schedules.error} reload={schedules.reload} testid="vms-schedules">
                {(d) => (
                    <>
                        <DataTable rows={d.items} rowKey={(s) => s.id} empty="No schedules." columns={[
                            { key: 'n', header: 'Schedule', render: (s) => <span><strong>{s.name}</strong><span className="block text-[11px] text-foreground-muted">{s.cadence} · {activityName(s.activity)} · {s.targets.join(', ')}</span></span> },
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
            <ScannerPanel />
            {open && <ScanDetail scanId={open} onClose={() => setOpen(null)} onChanged={() => scans.reload()} />}
        </>
    );
}
