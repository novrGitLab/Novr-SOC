'use client';

// The organization's assessment setup in one place: readiness at a glance, the standing authorization (with its expiry),
// approved scope, the built-in assessment profiles and the scanners that run them. There is no separate scan policy to create
// before an assessment: granting the standing authorization is the only step, and the safety limits further down are optional.
import { OwnershipPanel } from './Ownership';
import Link from 'next/link';
import { useCallback, useState, type FormEvent } from 'react';
import { CheckCircle2, CircleDashed, TriangleAlert } from 'lucide-react';
import { Tag, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill, type Tone } from '@/components/features/vms/ui';
import { vlmApi, vmsxApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { selectCls, useAction } from '@/foundation/ui/module';
import { capability, customerText, scannerLabel } from '@/foundation/ui/names';
import { DataTable, Field, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';
import { readiness, useCapabilities } from './Engines';

const DAY = 86_400_000;
/** A scope the platform maintains for managed endpoints (its authorization reference says so) as opposed to one a person approved. */
const isStanding = (x: { authorization_reference: string }) => x.authorization_reference.startsWith('Standing authorization');
const daysLeft = (iso: string | null | undefined) => (iso ? Math.ceil((new Date(iso).getTime() - Date.now()) / DAY) : null);

type Item = { label: string; tone: Tone; value: string; hint: string; ok: boolean | null };

function Check({ i }: { i: Item }) {
    const Icon = i.ok === true ? CheckCircle2 : i.ok === false ? TriangleAlert : CircleDashed;
    return (
        <li className="rounded-xl border border-border p-3 min-w-0">
            <p className="flex items-center gap-2 text-xs font-semibold text-foreground-muted"><Icon className="w-4 h-4 shrink-0" aria-hidden />{i.label}</p>
            <p className="mt-1 text-sm font-bold wrap-any">{i.value}</p>
            <p className="text-[11px] text-foreground-muted mt-0.5">{i.hint}</p>
        </li>
    );
}

/** Four plain facts that decide whether an assessment can run now. */
export function ReadinessSummary() {
    const { orgId } = useSession();
    const policy = useResource(useCallback(() => vmsxApi.policy(orgId), [orgId]));
    const status = useResource(useCallback(() => vmsxApi.status(orgId), [orgId]));
    const scopes = useResource(useCallback(() => vmsxApi.scopes(orgId), [orgId]));
    const caps = useCapabilities();
    const p = policy.data;
    const scanners = status.data?.workers ?? [];
    const live = scanners.filter((w) => !w.stale && w.state === 'ok');
    const rows = caps.data?.items ?? [];
    const ready = rows.filter((e) => readiness(e).ready).length;
    const enabled = rows.filter((e) => e.enabled).length;
    const left = daysLeft(p?.standing_valid_until);
    const items: Item[] = [
        { label: 'Authorization', ok: p ? p.standing_active : null, tone: 'neutral',
            value: !p ? 'Checking…' : p.standing_active ? `Active${left !== null ? ` · ${left} day(s) left` : ''}` : 'Not granted',
            hint: p?.standing_active ? `Valid until ${fmt(p.standing_valid_until)}` : 'Grant it below to make managed endpoints eligible for assessment.' },
        { label: 'Scanner', ok: status.data ? live.length > 0 : null, tone: 'neutral',
            value: !status.data ? 'Checking…' : live.length > 0 ? 'Reporting' : scanners.length ? 'Not reporting' : 'No scanner reported',
            hint: status.data?.scanning === 'enabled' ? 'Scanning is enabled for this installation.' : customerText(status.data?.reason) || 'Scanning is not enabled for this installation.' },
        { label: 'Capabilities', ok: caps.data ? ready > 0 : null, tone: 'neutral',
            value: !caps.data ? 'Checking…' : `${ready} of ${enabled} ready`,
            hint: caps.data && ready < enabled ? 'Capabilities become ready when their scanner first reports.' : 'Assessment capabilities that can run now.' },
        { label: 'Approved scope', ok: scopes.data ? (p?.standing_active || scopes.data.items.length > 0) : null, tone: 'neutral',
            value: !scopes.data ? 'Checking…' : p?.standing_active ? `Managed endpoints${scopes.data.items.filter((x) => !isStanding(x)).length ? ` + ${scopes.data.items.filter((x) => !isStanding(x)).length} explicit` : ''}` : scopes.data.items.length ? `${scopes.data.items.length} explicit scope(s)` : 'None yet',
            hint: 'Targets must be inside approved scope and outside protected networks.' },
    ];
    return (
        <Card>
            <SectionTitle title="Assessment readiness" hint="What decides whether an assessment can run now" />
            <ul className="mt-3 grid gap-2 sm:grid-cols-2 xl:grid-cols-4" data-testid="vlm-readiness">{items.map((i) => <Check key={i.label} i={i} />)}</ul>
        </Card>
    );
}

/** The single standing authorization: grant (with an expiry), see it, or withdraw it. */
export function AuthorizationPanel() {
    const { orgId, can } = useSession();
    const policy = useResource(useCallback(() => vmsxApi.policy(orgId), [orgId]));
    const [f, setF] = useState({ ref: '', confirm: false, days: 365 });
    const act = useAction();
    async function grant(e: FormEvent) {
        e.preventDefault();
        if (await act.run(() => vmsxApi.grantAuthorization(orgId, { authorization_reference: f.ref.trim(), confirm_ownership: true, valid_days: f.days }),
            'Standing authorization recorded. Managed endpoints that report to the platform are now eligible for assessment.')) policy.reload();
    }
    return (
        <Loaded title="Standing authorization" hint="One authorization for the whole organization; no separate scan policy is needed" data={policy.data} error={policy.error} reload={policy.reload} testid="vms-authorization">
            {(p) => (
                <div className="space-y-3">
                    {act.notice}
                    {p.standing_active ? (
                        <div className="text-sm flex flex-wrap items-center gap-3">
                            <StatusPill tone="good" label="Authorization active" />
                            <span className="text-xs">Reference: {p.authorization_reference} · granted {fmt(p.standing_authorized_at)} by {p.standing_authorized_by_label ?? 'an administrator'}
                                {' '}· <strong>expires {fmt(p.standing_valid_until)}</strong>{daysLeft(p.standing_valid_until) !== null ? ` (${daysLeft(p.standing_valid_until)} day(s))` : ''}</span>
                            {can('vms:scope') && <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => vmsxApi.revokeAuthorization(orgId), 'Authorization withdrawn: standing scopes expired.').then(() => policy.reload())}>Withdraw</button>}
                        </div>
                    ) : can('vms:scope') ? (
                        <form onSubmit={grant} className="flex flex-wrap items-end gap-3">
                            <p className="text-xs text-foreground-muted basis-full">Without a standing authorization nothing is assessed. Granting it states that your organization owns, or may assess, the endpoints it manages. It covers managed endpoints (agents that are enrolled and reporting)
                                and nothing else: assets added by hand, found by discovery or on public addresses need an explicit scope below. Protected networks, rate limits, scan windows and the audit trail still apply.</p>
                            <Field label="Third-party authorization reference"><TextInput required minLength={3} maxLength={200} value={f.ref} placeholder="Ticket, contract or policy id" onChange={(e) => setF({ ...f, ref: e.target.value })} /></Field>
                            <Field label="Valid for"><select className={selectCls} value={f.days} onChange={(e) => setF({ ...f, days: Number(e.target.value) })}>
                                <option value={30}>30 days</option><option value={90}>90 days</option><option value={180}>180 days</option><option value={365}>1 year</option></select></Field>
                            <label className="text-xs flex items-center gap-2"><input type="checkbox" checked={f.confirm} onChange={(e) => setF({ ...f, confirm: e.target.checked })} /> I confirm ownership of these networks</label>
                            <button className={btn('primary')} type="submit" disabled={act.busy || !f.confirm}>Grant authorization</button>
                        </form>
                    ) : <p className="text-xs text-foreground-muted">An administrator with the scan-scope permission must grant the organization&apos;s standing authorization before assessments can run.</p>}
                </div>
            )}
        </Loaded>
    );
}

/** Approved scope: what the standing authorization covers, plus explicit scopes (public addresses, schedules) with their expiry. */
export function ScopePanel() {
    const { orgId, can } = useSession();
    const policy = useResource(useCallback(() => vmsxApi.policy(orgId), [orgId]));
    const scopes = useResource(useCallback(() => vmsxApi.scopes(orgId), [orgId]));
    const [s, setS] = useState({ kind: 'domain' as 'ip' | 'cidr' | 'domain', value: '', ref: '', days: 30 });
    const act = useAction();
    async function add(e: FormEvent) {
        e.preventDefault();
        if (await act.run(() => vmsxApi.createScope(orgId, { entry: { kind: s.kind, value: s.value.trim(), site_id: null }, allowed_activities: ['vuln_openvas'],
            authorization_reference: s.ref.trim(), valid_days: s.days }), 'Scope approved.')) { scopes.reload(); setS({ ...s, value: '' }); }
    }
    return (
        <>
        <Loaded title="Approved scope" hint="Assessments can only touch approved scope, and never a protected network" data={scopes.data} error={scopes.error} reload={scopes.reload} testid="vms-scopes-panel">
            {(d) => (
                <div className="space-y-3">
                    {act.notice}
                    <p className="text-xs text-foreground-muted">{policy.data?.standing_active
                        ? 'Managed endpoints are covered by the standing authorization. Add an explicit scope for any other asset, public address or domain.'
                        : 'Grant the standing authorization to cover managed endpoints, or approve explicit scopes below.'}</p>
                    <DataTable testid="vms-scopes" rows={d.items} rowKey={(x) => x.id} empty="No explicit scope. Managed endpoints are covered by the standing authorization once granted." columns={[
                        { key: 'v', header: 'Scope', render: (x) => <span><Tag>{isStanding(x) ? 'managed endpoints' : x.entry.kind === 'cidr' ? 'range' : x.entry.kind}</Tag> <span className="font-mono break-all">{x.entry.value}</span></span> },
                        { key: 'r', header: 'Authorization', render: (x) => <span className="text-xs">{x.authorization_reference}</span> },
                        { key: 'e', header: 'Expires', render: (x) => <span className="text-xs">{fmt(x.valid_until)}</span> },
                    ]} />
                    {can('vms:scope') && (
                        <form onSubmit={add} className="flex flex-wrap items-end gap-2">
                            <Field label="Kind"><select className={selectCls} value={s.kind} onChange={(e) => setS({ ...s, kind: e.target.value as typeof s.kind })}><option value="domain">domain</option><option value="ip">address</option><option value="cidr">range (CIDR)</option></select></Field>
                            <Field label="Address, range or name"><TextInput required value={s.value} placeholder="203.0.113.0/28 · app.example.com" onChange={(e) => setS({ ...s, value: e.target.value })} /></Field>
                            <Field label="Third-party authorization reference"><TextInput required minLength={3} value={s.ref} onChange={(e) => setS({ ...s, ref: e.target.value })} /></Field>
                            <Field label="Valid (days)"><TextInput type="number" min={1} max={90} value={s.days} onChange={(e) => setS({ ...s, days: Number(e.target.value) })} /></Field>
                            <button className={btn('primary')} type="submit" disabled={act.busy}>Approve third-party scope</button>
                        </form>
                    )}
                </div>
            )}
        </Loaded>
        <OwnershipPanel onChange={scopes.reload} />
        </>
    );
}

/** The built-in assessment profiles, by what they do. */
export function ProfilesPanel() {
    const { orgId } = useSession();
    const profiles = useResource(useCallback(() => vlmApi.profiles(orgId), [orgId]));
    return (
        <Loaded title="Assessment profiles" hint="Built in; chosen when you start an assessment" data={profiles.data} error={profiles.error} reload={profiles.reload} testid="vlm-profiles">
            {(d) => (
                <ul className="grid gap-2 md:grid-cols-2 xl:grid-cols-3">
                    {d.items.map((p) => (
                        <li key={p.key} className={`rounded-xl border border-border p-3 text-sm ${p.available ? '' : 'opacity-60'}`}>
                            <p className="font-semibold">{customerText(p.label)}</p>
                            <p className="text-xs text-foreground-muted">{customerText(p.summary)}</p>
                            <p className="mt-1.5 flex flex-wrap gap-1">{[...new Set(p.stages.map((x) => capability(x.engine).name))].map((n) => <Tag key={n}>{n}</Tag>)}{p.needs_credential && <Tag strong>needs a credential</Tag>}</p>
                            {!p.available && <p className="text-[11px] text-red mt-1">Not available yet: {customerText(p.unavailable_reason)}</p>}
                        </li>
                    ))}
                </ul>
            )}
        </Loaded>
    );
}

/** Scanner readiness by role. Host, container and identity names are never shown. */
export function ScannerPanel() {
    const { orgId } = useSession();
    const status = useResource(useCallback(() => vmsxApi.status(orgId), [orgId]));
    return (
        <Loaded title="Scanners" hint="Where assessments run, and the networks each can reach" data={status.data} error={status.error} reload={status.reload} testid="vms-connectivity">
            {(s) => s.workers.length === 0 ? <p className="text-xs text-foreground-muted">No scanner has reported yet. It only reports while scanning is enabled for this installation.</p> : (
                <>
                    <ul className="space-y-2 text-sm">{s.workers.map((w, i) => (
                        <li key={w.identity_name} className="rounded-xl border border-border p-3 min-w-0">
                            <p className="flex flex-wrap items-center gap-2"><strong>{scannerLabel(w.engine, i)}</strong>
                                <StatusPill tone={w.stale ? 'critical' : w.state === 'ok' ? 'good' : 'warning'} label={w.stale ? 'Not reporting' : w.state === 'ok' ? 'Ready' : 'Needs attention'} />
                                <span className="text-[11px] text-foreground-muted">last report {fmt(w.last_heartbeat_at)}</span></p>
                            {w.engine_detail && <p className="text-[11px] text-foreground-muted mt-1 wrap-any">{customerText(w.engine_detail)}</p>}
                        </li>))}</ul>
                    <details className="mt-3 rounded-xl border border-border p-3">
                        <summary className="cursor-pointer font-semibold text-sm">Reaching a private network</summary>
                        <p className="mt-2 text-[13px] text-foreground-muted">A target is only assessed when a scanner can route to it and it lies inside that scanner&apos;s declared networks; anything else is refused with the reason.
                            Adding a route is an administrator task on the scanner host, reviewed and audited outside this application. NovrSOC never changes host networking from this page.</p>
                    </details>
                </>
            )}
        </Loaded>
    );
}

export function StartAssessmentLink() {
    return <p className="text-xs"><Link href="/app/vms/scans" className="text-purple hover:underline">Start an assessment</Link></p>;
}
