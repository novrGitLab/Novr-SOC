'use client';

// The simplified scan request: target (typed or chosen from the asset inventory) -> scope detection (which approved,
// unexpired scope covers it, and whether it is a private address that needs a scanner route) -> scan type (only the
// activities the scope allows) -> timing (now, or a recurring schedule saved disabled) -> review. It reuses the existing
// endpoints (POST /vms/scans, POST /vms/schedules); the server re-checks scope, policy, windows and protected networks,
// so this view only guides: it never widens what may be scanned.
import { useCallback, useMemo, useState } from 'react';
import { DetailOverlay, btn } from '@/components/features/vms/kit';
import { assetsApi, vmsxApi } from '@/foundation/api/modules';
import { newIdempotencyKey } from '@/foundation/api/paths';
import type { Schemas } from '@/foundation/api/client';
import { useSession } from '@/foundation/session/SessionProvider';
import { Field, TextInput, fmt } from '@/foundation/ui/pilot';
import { selectCls, useAction } from '@/foundation/ui/module';
import { activityName } from '@/foundation/ui/names';
import { useResource } from '@/foundation/ui/useResource';

type Scope = Schemas['VmsScopeView'];
type Activity = Schemas['ScanActivity'];
const STEPS = ['Target', 'Scope', 'Scan type', 'Timing', 'Review'] as const;
const PROFILE: Record<'discovery' | 'standard' | 'full', string> = {
    discovery: 'Light: reachability and open services only', standard: 'Standard: the usual vulnerability checks (recommended)',
    full: 'Thorough: every check; slower, more load on the target',
};

const ipv4 = (s: string) => {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
    if (!m) return null;
    const p = m.slice(1).map(Number);
    return p.some((x) => x > 255) ? null : ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
};
function covers(scope: Scope, target: string): boolean {
    const t = target.trim().toLowerCase(), v = scope.entry.value.toLowerCase();
    if (scope.entry.kind === 'ip') return t === v;
    if (scope.entry.kind === 'domain') return t === v || t.endsWith(`.${v}`);
    const [net, bits] = v.split('/'), a = ipv4(t), n = ipv4(net), b = Number(bits);
    if (a === null || n === null || !(b >= 0 && b <= 32)) return false;
    const mask = b === 0 ? 0 : (~0 << (32 - b)) >>> 0;
    return ((a & mask) >>> 0) === ((n & mask) >>> 0);
}
export function isPrivate(target: string): boolean {
    const a = ipv4(target.trim());
    if (a === null) return /\.(local|lan|internal|corp|home)$/i.test(target.trim());
    const in4 = (net: string, b: number) => covers({ entry: { kind: 'cidr', value: `${net}/${b}` } } as Scope, target.trim());
    return in4('10.0.0.0', 8) || in4('172.16.0.0', 12) || in4('192.168.0.0', 16) || in4('100.64.0.0', 10);
}

export function ScanWizard({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
    const { orgId, can } = useSession();
    const act = useAction();
    const scopes = useResource(useCallback(() => vmsxApi.scopes(orgId), [orgId]));
    const assets = useResource(useCallback(() => assetsApi.list(orgId, { limit: 200 }), [orgId]));
    const [step, setStep] = useState(0);
    const [target, setTarget] = useState('');
    const [activity, setActivity] = useState<Activity>('vuln_openvas');
    const [profile, setProfile] = useState<'discovery' | 'standard' | 'full'>('standard');
    const [timing, setTiming] = useState<{ when: 'now' | 'recurring'; cadence: 'daily' | 'weekly' | 'monthly'; name: string }>({ when: 'now', cadence: 'weekly', name: '' });
    const [now] = useState(() => Date.now());
    const valid = useMemo(() => (scopes.data?.items ?? []).filter((s) => new Date(s.valid_until).getTime() > now), [scopes.data, now]);
    const expired = useMemo(() => (scopes.data?.items ?? []).filter((s) => new Date(s.valid_until).getTime() <= now && covers(s, target)), [scopes.data, now, target]);
    const scope = valid.find((s) => covers(s, target)) ?? null;
    const allowed: Activity[] = scope?.allowed_activities.filter((a) => a === 'vuln_openvas' || a === 'ports') ?? [];
    const priv = isPrivate(target);
    const canNext = [target.trim().length > 0, scope !== null, allowed.includes(activity), timing.when === 'now' || timing.name.trim().length >= 3, true][step];

    async function submit() {
        const ok = timing.when === 'now'
            ? await act.run(() => vmsxApi.createScan(orgId, { idempotency_key: newIdempotencyKey('scan'), scope_id: scope!.id, activity, targets: [target.trim()], profile }),
                'Scan queued. A scanner claims it on its next cycle, inside the scan window; progress appears in the scan list.')
            : await act.run(() => vmsxApi.createSchedule(orgId, { scope_id: scope!.id, name: timing.name.trim(), activity, cadence: timing.cadence, enabled: false, targets: [target.trim()] }),
                'Schedule saved, disabled. A scope manager enables it after review.');
        if (ok) { onDone(); onClose(); }
    }

    return (
        <DetailOverlay open onClose={onClose} testid="scan-wizard" title="Request a scan" subtitle={`Step ${step + 1} of ${STEPS.length}: ${STEPS[step]}`}>
            <ol className="flex flex-wrap gap-1.5 text-[11px]" aria-label="Steps">{STEPS.map((s, i) => (
                <li key={s} aria-current={i === step ? 'step' : undefined}
                    className={`rounded-full border px-2 py-0.5 ${i === step ? 'border-purple bg-purple/10 font-semibold' : i < step ? 'border-border' : 'border-border text-foreground-muted'}`}>{i + 1}. {s}</li>))}</ol>

            {step === 0 && (
                <section className="space-y-3">
                    <Field label="Address or host name"><TextInput autoFocus value={target} placeholder="203.0.113.10 · app.example.com · 10.20.0.5" onChange={(e) => setTarget(e.target.value)} data-testid="wizard-target" /></Field>
                    {(assets.data?.items.length ?? 0) > 0 && (
                        <Field label="…or choose an asset"><select className={selectCls} value="" onChange={(e) => e.target.value && setTarget(e.target.value)} data-testid="wizard-asset">
                            <option value="">Choose an asset…</option>
                            {assets.data!.items.filter((a) => a.primary_ip || a.fqdn).map((a) => <option key={a.id} value={a.primary_ip ?? a.fqdn ?? ''}>{a.display_name} ({a.primary_ip ?? a.fqdn})</option>)}
                        </select></Field>)}
                    <p className="text-xs text-foreground-muted">One target per request. A range is scanned through its approved scope by a scope manager.</p>
                </section>
            )}

            {step === 1 && (
                <section className="space-y-2 text-sm" data-testid="wizard-scope" data-covered={scope ? 'yes' : 'no'}>
                    {!scopes.data && !scopes.error ? <p>Checking approved scopes…</p> : scope ? (
                        <p className="rounded-xl border border-border bg-card-muted p-3"><strong>{target}</strong> is covered by the approved scope <strong>{scope.entry.value}</strong>
                            {' '}(authorization {scope.authorization_reference}, valid until {fmt(scope.valid_until)}).</p>
                    ) : (
                        <div className="rounded-xl border border-amber/50 bg-amber/5 p-3 space-y-1">
                            <p><strong>{target || 'This target'}</strong> is not inside an approved, unexpired scope, so it cannot be scanned.</p>
                            {expired.length > 0 && <p className="text-xs">It was covered by {expired.map((s) => s.entry.value).join(', ')}, which expired on {fmt(expired[0].valid_until)}. The scope must be renewed with a current authorization.</p>}
                            <p className="text-xs">{can('vms:scope') ? 'Approve a scope on this page (Approved scopes), with the written authorization reference, then come back.' : 'Ask a scope manager to approve it, with the written authorization of the system owner.'}</p>
                        </div>
                    )}
                    {priv && (
                        <div className="rounded-xl border border-border p-3 text-xs space-y-1" data-testid="wizard-private">
                            <p className="font-semibold">Private address: a scanner needs a route into this network</p>
                            <ul className="list-disc pl-5 space-y-0.5">
                                <li><strong>Site tunnel:</strong> a WireGuard tunnel from the network to the NovrVMS scanner host. The platform team provisions it; private keys are generated on each side and never shared.</li>
                                <li><strong>Local scanner:</strong> a NovrVMS scanner installed inside the network, with its own organization-bound credential.</li>
                                <li>Without either, the scan reports the target as <em>no route</em> and nothing is probed. See “Scanner connectivity” on this page.</li>
                            </ul>
                        </div>
                    )}
                </section>
            )}

            {step === 2 && (
                <section className="space-y-3">
                    <Field label="What to check"><select className={selectCls} value={activity} onChange={(e) => setActivity(e.target.value as Activity)} data-testid="wizard-activity">
                        {allowed.map((a) => <option key={a} value={a}>{activityName(a)}</option>)}</select></Field>
                    {activity === 'vuln_openvas' && (
                        <Field label="Depth"><select className={selectCls} value={profile} onChange={(e) => setProfile(e.target.value as typeof profile)}>
                            {(Object.keys(PROFILE) as (keyof typeof PROFILE)[]).map((k) => <option key={k} value={k}>{PROFILE[k]}</option>)}</select></Field>)}
                    {allowed.length === 0 && <p className="text-xs text-foreground-muted">The scope allows no scan type this page offers.</p>}
                </section>
            )}

            {step === 3 && (
                <section className="space-y-3 text-sm">
                    <label className="flex items-center gap-2"><input type="radio" checked={timing.when === 'now'} onChange={() => setTiming({ ...timing, when: 'now' })} /> As soon as allowed (inside the organization&apos;s scan window)</label>
                    {can('vms:scope') && <label className="flex items-center gap-2"><input type="radio" checked={timing.when === 'recurring'} onChange={() => setTiming({ ...timing, when: 'recurring' })} /> Recurring (saved disabled; enabled after review)</label>}
                    {timing.when === 'recurring' && (
                        <div className="flex flex-wrap gap-2">
                            <Field label="Name"><TextInput value={timing.name} minLength={3} onChange={(e) => setTiming({ ...timing, name: e.target.value })} /></Field>
                            <Field label="Cadence"><select className={selectCls} value={timing.cadence} onChange={(e) => setTiming({ ...timing, cadence: e.target.value as typeof timing.cadence })}>
                                <option value="daily">daily</option><option value="weekly">weekly</option><option value="monthly">monthly</option></select></Field>
                        </div>)}
                </section>
            )}

            {step === 4 && scope && (
                <dl className="grid grid-cols-[minmax(7rem,10rem)_minmax(0,1fr)] gap-y-1.5 text-sm" data-testid="wizard-review">
                    <dt className="text-foreground-muted">Target</dt><dd className="wrap-any font-mono">{target.trim()}</dd>
                    <dt className="text-foreground-muted">Scope</dt><dd>{scope.entry.value} · {scope.authorization_reference}</dd>
                    <dt className="text-foreground-muted">Scan</dt><dd>{activityName(activity)}{activity === 'vuln_openvas' ? ` · ${profile}` : ''}</dd>
                    <dt className="text-foreground-muted">When</dt><dd>{timing.when === 'now' ? 'as soon as allowed' : `${timing.cadence}, saved disabled`}</dd>
                    <dt className="text-foreground-muted">Checks</dt><dd className="text-xs">The server re-checks the scope, protected networks, the scan window and rate limits when the request is made, when a scanner claims it and for every result.</dd>
                </dl>
            )}

            {act.msg && <p role="status" className={`text-sm ${act.msg.ok ? '' : 'text-red'}`}>{act.msg.text}</p>}
            <div className="flex justify-between gap-2 pt-2">
                <button className={btn('secondary')} onClick={() => (step ? setStep(step - 1) : onClose())}>{step ? 'Back' : 'Cancel'}</button>
                {step < STEPS.length - 1
                    ? <button className={btn('primary')} disabled={!canNext} onClick={() => setStep(step + 1)} data-testid="wizard-next">Next</button>
                    : <button className={btn('primary')} disabled={act.busy || !scope} onClick={() => void submit()} data-testid="wizard-submit">{timing.when === 'now' ? 'Request scan' : 'Save schedule'}</button>}
            </div>
        </DetailOverlay>
    );
}
