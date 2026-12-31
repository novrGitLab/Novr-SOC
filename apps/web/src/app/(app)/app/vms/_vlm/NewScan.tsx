'use client';

// Guided scan creation: profile, scope and targets, credential, then a plan preview that writes nothing, then start.
// The API re-checks everything the preview shows (scope, protected networks, windows, caps, credential bindings).
import { capability, customerText } from '@/foundation/ui/names';
import { useRouter } from 'next/navigation';
import { useCallback, useMemo, useState } from 'react';
import { Tag, btn } from '@/components/features/vms/kit';
import type { Schemas } from '@/foundation/api/client';
import { vlmApi, vmsxApi } from '@/foundation/api/modules';
import { msspApi } from '@/foundation/api/mssp';
import { newIdempotencyKey } from '@/foundation/api/paths';
import { useSession } from '@/foundation/session/SessionProvider';
import { StateTag, selectCls, useAction } from '@/foundation/ui/module';
import { Field, Loaded } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';
import { StageTable } from './RunsPanel';

type Plan = Schemas['ScanPlan'];

export function NewScan() {
    const { orgId, can } = useSession();
    const router = useRouter();
    const act = useAction();
    const profiles = useResource(useCallback(() => vlmApi.profiles(orgId), [orgId]));
    const scopes = useResource(useCallback(() => vmsxApi.scopes(orgId), [orgId]));
    const creds = useResource(useCallback(() => (can('vms:scope') ? msspApi.credentials(orgId) : Promise.resolve(null)), [orgId, can]));
    const [profile, setProfile] = useState<Schemas['ScanProfile']['key'] | ''>('');
    const [scopeId, setScopeId] = useState('');
    const [targets, setTargets] = useState('');
    const [credId, setCredId] = useState('');
    const [plan, setPlan] = useState<Plan | null>(null);
    const [key, setKey] = useState(() => newIdempotencyKey('vlm-run'));
    const chosen = profiles.data?.items.find((p) => p.key === profile);
    const list = useMemo(() => targets.split(/[\s,]+/).map((t) => t.trim()).filter(Boolean), [targets]);
    const body = (): Schemas['ScanPlanRequest'] | null => (profile && scopeId && list.length ? { profile, scope_id: scopeId, targets: list, credential_ids: credId ? [credId] : [] } : null);
    if (!can('vms:scan')) return null;
    const scanCreds = (creds.data?.items ?? []).filter((c) => c.purpose === 'vms_scan' && !c.revoked_at);
    const reset = () => { setPlan(null); setKey(newIdempotencyKey('vlm-run')); };
    return (
        <Loaded title="Start a scan" hint="Choose a profile, check the plan, then start. Nothing is queued until you start it." data={profiles.data} error={profiles.error} reload={profiles.reload} testid="vlm-new-scan">
            {(pl) => (
                <div className="space-y-4">
                    {act.notice}
                    <fieldset>
                        <legend className="text-xs font-semibold mb-2">1. Profile</legend>
                        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2">
                            {pl.items.map((p) => (
                                <label key={p.key} className={`block rounded-xl border p-3 text-sm cursor-pointer ${profile === p.key ? 'border-purple ring-2 ring-purple/30' : 'border-border'} ${p.available ? '' : 'opacity-60'}`}>
                                    <input type="radio" name="profile" className="sr-only" disabled={!p.available} checked={profile === p.key} onChange={() => { setProfile(p.key); reset(); }} />
                                    <span className="font-semibold">{customerText(p.label)}</span>
                                    <span className="block text-xs text-foreground-muted">{customerText(p.summary)}</span>
                                    <span className="mt-1 flex flex-wrap gap-1">{[...new Set(p.stages.map((s) => capability(s.engine).name))].map((n) => <Tag key={n}>{n}</Tag>)}{p.needs_credential && <Tag strong>credential</Tag>}</span>
                                    {!p.available && <span className="block text-[11px] text-red mt-1">Unavailable: {customerText(p.unavailable_reason)}</span>}
                                </label>
                            ))}
                        </div>
                    </fieldset>
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                        <Field label="2. Approved scope">
                            <select className={selectCls} value={scopeId} onChange={(e) => { setScopeId(e.target.value); reset(); }}>
                                <option value="">Choose a scope</option>
                                {(scopes.data?.items ?? []).map((s) => <option key={s.id} value={s.id}>{s.entry.kind} {s.entry.value}</option>)}
                            </select>
                        </Field>
                        <Field label="Targets (hosts, addresses or CIDR ranges, separated by commas or spaces)">
                            <textarea className={`${selectCls} font-mono`} rows={2} value={targets} onChange={(e) => { setTargets(e.target.value); reset(); }} />
                        </Field>
                        {(chosen?.needs_credential || scanCreds.length > 0) && (
                            <Field label={chosen?.needs_credential ? '3. Credential (required)' : '3. Credential (optional)'}>
                                <select className={selectCls} value={credId} onChange={(e) => { setCredId(e.target.value); reset(); }}>
                                    <option value="">None</option>
                                    {scanCreds.map((c) => <option key={c.id} value={c.id}>{c.name} ({c.kind})</option>)}
                                </select>
                            </Field>
                        )}
                    </div>
                    <div className="flex gap-2">
                        <button className={btn('secondary')} disabled={act.busy || !body()} data-testid="vlm-plan"
                            onClick={() => { const b = body(); if (b) void act.run(() => vlmApi.plan(orgId, b)).then((r) => setPlan(r ?? null)); }}>Check the plan</button>
                        <button className={btn('primary')} disabled={act.busy || !plan?.runnable} data-testid="vlm-start"
                            onClick={() => { const b = body(); if (!b) return; void act.run(() => vlmApi.createRun(orgId, { ...b, idempotency_key: key }), 'Scan run started.')
                                .then((r) => { if (r) router.push(`/app/vms/scans/${r.run_id}`); }); }}>Start scan</button>
                    </div>
                    {plan && (
                        <div className="space-y-2" data-testid="vlm-plan-result">
                            <p className="text-xs"><StateTag state={plan.runnable ? 'ok' : 'refused'} label={plan.runnable ? 'Can run' : 'Cannot run yet'} /> {plan.estimated_targets} target(s) after expansion</p>
                            {plan.blockers.length > 0 && <ul className="text-xs text-red list-disc pl-5">{plan.blockers.map((b) => <li key={b}>{b}</li>)}</ul>}
                            {plan.warnings.length > 0 && <ul className="text-xs text-foreground-muted list-disc pl-5">{plan.warnings.map((b) => <li key={b}>{b}</li>)}</ul>}
                            <StageTable stages={plan.stages} />
                        </div>
                    )}
                </div>
            )}
        </Loaded>
    );
}
