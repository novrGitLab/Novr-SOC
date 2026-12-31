'use client';

// Proof that the organization controls a public domain or address it owns. A verified claim backs scopes without a manual approval, covers
// subdomains of a verified domain, expires, and can be withdrawn (which ends every scope derived from it). Third-party targets keep the explicit reference above.
import { useCallback, useState, type FormEvent } from 'react';
import { btn } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import { request, type Schemas } from '@/foundation/api/client';
import { fillPath } from '@/foundation/api/paths';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Field, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { selectCls, useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';

const LIST = '/api/v1/vms/ownership' as const;
const VERIFY = '/api/v1/vms/ownership/{ownership_id}/verify' as const;
const INVALIDATE = '/api/v1/vms/ownership/{ownership_id}/invalidate' as const;
const SCOPES = '/api/v1/vms/scopes' as const;
const TONE = { verified: 'good', pending: 'warning', failed: 'critical', invalidated: 'neutral' } as const;

export function OwnershipPanel({ onChange }: { onChange: () => void }) {
    const { orgId, can } = useSession();
    const [version, setVersion] = useState(0);
    const res = useResource(useCallback(() => (version >= 0 ? request<Schemas['VmsOwnershipList']>(LIST, { orgId }) : Promise.reject(new Error('unreachable'))), [orgId, version]));
    const [f, setF] = useState({ kind: 'domain' as 'domain' | 'ip', value: '', method: 'dns_txt' as 'dns_txt' | 'http_file' });
    const act = useAction();
    const bump = () => { setVersion((v) => v + 1); onChange(); };
    async function start(e: FormEvent) {
        e.preventDefault();
        if (await act.run(() => request<Schemas['VmsOwnershipView']>(LIST, { method: 'POST', orgId, body: { ...f, value: f.value.trim() } }), 'Follow the steps below, then choose Verify.')) { setF({ ...f, value: '' }); bump(); }
    }
    return (
        <Loaded title="Owned public targets" hint="Prove you control a domain or address you own. No manual approval is needed for a verified target." data={res.data} error={res.error} reload={res.reload} testid="vms-ownership">
            {(d) => (
                <div className="space-y-3">
                    {act.notice}
                    <DataTable rows={d.items} rowKey={(o) => o.id} caption="Ownership claims" empty="No claims yet." columns={[
                        { key: 'v', header: 'Target', render: (o) => <span><span className="text-xs">{o.kind === 'ip' ? 'address' : 'domain'}</span> <span className="font-mono break-all">{o.value}</span></span> },
                        { key: 's', header: 'State', render: (o) => <span><StatusPill tone={TONE[o.status]} label={o.status} />{o.last_failure && o.status !== 'verified' ? <p className="text-xs mt-1">{o.last_failure}</p> : null}</span> },
                        { key: 'i', header: 'How to prove it', render: (o) => (o.status === 'verified' ? <span className="text-xs">Verified {fmt(o.verified_at)}; valid until {fmt(o.valid_until)}; {o.active_scopes} active scope(s)</span>
                            : o.status === 'invalidated' ? <span className="text-xs">Withdrawn: {o.invalidated_reason}</span> : <ol className="list-decimal pl-4 text-xs">{o.instructions.map((x) => <li key={x} className="break-all">{x}</li>)}</ol>) },
                        { key: 'x', header: '', render: (o) => (can('vms:scope') ? (
                            <span className="flex flex-wrap gap-1">
                                {o.status !== 'invalidated' && <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => request<Schemas['VmsOwnershipView']>(fillPath(VERIFY, { ownership_id: o.id }), { method: 'POST', orgId }), 'Checked.').then(bump)}>{o.status === 'verified' ? 'Re-check' : 'Verify'}</button>}
                                {o.status === 'verified' && <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => request<Schemas['VmsScopeView']>(SCOPES, { method: 'POST', orgId, body: { entry: { kind: o.kind, value: o.value, site_id: null }, allowed_activities: ['vuln_openvas'], ownership_id: o.id, valid_days: 30 } }), 'Scope added.').then(bump)}>Add scope</button>}
                                {o.status !== 'invalidated' && <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => request<Schemas['VmsOwnershipView']>(fillPath(INVALIDATE, { ownership_id: o.id }), { method: 'POST', orgId, body: { reason: 'Withdrawn by an administrator' } }), 'Withdrawn: derived scopes have ended.').then(bump)}>Withdraw</button>}
                            </span>) : null) },
                    ]} />
                    {can('vms:scope') && (
                        <form onSubmit={start} className="flex flex-wrap items-end gap-2">
                            <Field label="Kind"><select className={selectCls} value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value as typeof f.kind, method: e.target.value === 'ip' ? 'http_file' : f.method })}><option value="domain">domain</option><option value="ip">address</option></select></Field>
                            <Field label="Domain or public address"><TextInput required value={f.value} placeholder="example.com" onChange={(e) => setF({ ...f, value: e.target.value })} /></Field>
                            <Field label="Proof"><select className={selectCls} value={f.method} disabled={f.kind === 'ip'} onChange={(e) => setF({ ...f, method: e.target.value as typeof f.method })}><option value="dns_txt">DNS record</option><option value="http_file">Web file</option></select></Field>
                            <button className={btn('primary')} type="submit" disabled={act.busy}>Start verification</button>
                        </form>
                    )}
                </div>
            )}
        </Loaded>
    );
}
