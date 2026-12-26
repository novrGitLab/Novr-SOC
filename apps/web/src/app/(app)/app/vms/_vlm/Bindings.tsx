'use client';

// Which credential may be used against which scope, and what the last scan proved about it. A credential is tested only by the
// scan that uses it, never by a login probe, so "untested" is honest until a run has used it.
import { useCallback, useState } from 'react';
import { btn } from '@/components/features/vms/kit';
import { vlmApi, vmsxApi } from '@/foundation/api/modules';
import { msspApi } from '@/foundation/api/mssp';
import { useSession } from '@/foundation/session/SessionProvider';
import { StateTag, selectCls, useAction } from '@/foundation/ui/module';
import { DataTable, Field, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';

export function Bindings() {
    const { orgId, can } = useSession();
    const act = useAction();
    const list = useResource(useCallback(() => vlmApi.bindings(orgId), [orgId]));
    const creds = useResource(useCallback(() => msspApi.credentials(orgId), [orgId]));
    const scopes = useResource(useCallback(() => vmsxApi.scopes(orgId), [orgId]));
    const [credId, setCredId] = useState('');
    const [scopeId, setScopeId] = useState('');
    if (!can('vms:scope')) return null;
    const usable = (creds.data?.items ?? []).filter((c) => c.purpose === 'vms_scan' && !c.revoked_at);
    return (
        <Loaded title="Credential bindings" hint="A credential is used only against the scopes it is bound to" data={list.data} error={list.error} reload={list.reload} testid="vlm-bindings">
            {(d) => (
                <div className="space-y-3">
                    {act.notice}
                    <DataTable rows={d.items} rowKey={(b) => b.id} empty="No credential is bound to a scope yet." columns={[
                        { key: 'c', header: 'Credential', render: (b) => <span className="text-xs font-mono">{(usable.find((c) => c.id === b.credential_id)?.name) ?? b.credential_id.slice(0, 8)}</span> },
                        { key: 's', header: 'Scope', render: (b) => <span className="text-xs">{b.scope_label}</span> },
                        { key: 't', header: 'Last scan-proven test', render: (b) => <span className="text-xs"><StateTag state={b.last_test_state} /><span className="block text-foreground-muted">{b.last_test_detail}{b.last_tested_at && ` · ${fmt(b.last_tested_at)}`}</span></span> },
                        { key: 'x', header: '', render: (b) => <button className={btn('ghost')} disabled={act.busy}
                            onClick={() => void act.run(() => vlmApi.unbind(orgId, b.credential_id, b.scope_id), 'Binding removed.').then(() => list.reload())}>Unbind</button> },
                    ]} />
                    <div className="flex flex-wrap items-end gap-2">
                        <Field label="Credential"><select className={selectCls} value={credId} onChange={(e) => setCredId(e.target.value)}><option value="">Choose</option>
                            {usable.map((c) => <option key={c.id} value={c.id}>{c.name} ({c.kind})</option>)}</select></Field>
                        <Field label="Scope"><select className={selectCls} value={scopeId} onChange={(e) => setScopeId(e.target.value)}><option value="">Choose</option>
                            {(scopes.data?.items ?? []).map((s) => <option key={s.id} value={s.id}>{s.entry.kind} {s.entry.value}</option>)}</select></Field>
                        <button className={btn('secondary')} disabled={act.busy || !credId || !scopeId}
                            onClick={() => void act.run(() => vlmApi.bind(orgId, credId, scopeId), 'Bound.').then(() => list.reload())}>Bind</button>
                    </div>
                </div>
            )}
        </Loaded>
    );
}
