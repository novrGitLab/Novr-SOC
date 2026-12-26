'use client';

// Scan credential vault: least-privilege accounts for authenticated (credential-based) scans. Secrets are
// write-only: they are sent once to the API, encrypted (AES-256-GCM, key outside the database) and never shown again;
// only the scanning worker that holds a claimed job receives the credential that job references.
import { useCallback, useState } from 'react';
import { Tag, btn } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { msspApi } from '@/foundation/api/mssp';
import { useSession } from '@/foundation/session/SessionProvider';
import { useAction } from '@/foundation/ui/module';
import { DataTable, Field, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { inputCls } from '@/foundation/ui/sources';
import { useResource } from '@/foundation/ui/useResource';

const KINDS = [['ssh_password', 'SSH (username + password)'], ['ssh_key', 'SSH (username + private key)'], ['smb', 'Windows (SMB)'],
    ['esxi', 'VMware ESXi'], ['snmp', 'SNMP community'], ['snmp_v3', 'SNMPv3 (JSON secret)']] as const;

export function useScanCredentials() {
    const { orgId, can } = useSession();
    return useResource(useCallback(() => (can('vms:scope') ? msspApi.credentials(orgId)
        : Promise.resolve({ items: [], vault: 'unconfigured', detail: '' } as Schemas['CredentialList'])), [orgId, can]));
}

export function VaultPanel() {
    const { orgId, can } = useSession();
    const act = useAction();
    const creds = useScanCredentials();
    const [f, setF] = useState({ kind: 'ssh_password' as Schemas['CredentialCreate']['kind'], name: '', username: '', secret: '' });
    if (!can('vms:scope')) return null;
    return (
        <Loaded title="Scan credentials" hint="Write-only vault for credential-based scanning (least-privilege scan accounts)" data={creds.data} error={creds.error}
            reload={creds.reload} testid="vault">
            {(d) => (
                <>
                    {act.notice}
                    {d.vault !== 'ready' && <p className="text-xs text-red mb-2 break-words">Vault not configured: {d.detail}</p>}
                    <div className="max-h-72 overflow-y-auto">
                        <DataTable rows={d.items.filter((c) => c.purpose === 'vms_scan')} rowKey={(c) => c.id} empty="No scan credential stored." columns={[
                            { key: 'n', header: 'Name', render: (c) => <span className="font-semibold break-words">{c.name}</span> },
                            { key: 'k', header: 'Kind', render: (c) => <Tag>{c.kind}</Tag> },
                            { key: 'u', header: 'Account', render: (c) => <span className="font-mono text-xs">{c.username || '—'}</span> },
                            { key: 'v', header: 'Version', className: 'hidden md:table-cell', render: (c) => <span className="text-xs">v{c.version} · {c.fingerprint}</span> },
                            { key: 'use', header: 'Used', className: 'hidden md:table-cell', render: (c) => <span className="text-xs">{c.use_count}× · {fmt(c.last_used_at)}</span> },
                            { key: 's', header: 'State', render: (c) => <StatusPill tone={c.revoked_at ? 'neutral' : 'good'} label={c.revoked_at ? 'revoked' : 'active'} /> },
                            { key: 'x', header: '', render: (c) => c.revoked_at ? null : (
                                <div className="flex gap-1">
                                    <button className={btn('ghost')} onClick={() => { const s = window.prompt('New secret (not shown again)'); if (s) void act.run(() => msspApi.rotateCredential(orgId, c.id, s), 'Rotated.').then(() => creds.reload()); }}>Rotate</button>
                                    <button className={btn('ghost')} onClick={() => void act.run(() => msspApi.revokeCredential(orgId, c.id), 'Revoked: the secret was destroyed.').then(() => creds.reload())}>Revoke</button>
                                </div>) },
                        ]} />
                    </div>
                    {d.vault === 'ready' && (
                        <form className="mt-3 flex flex-wrap items-end gap-2" autoComplete="off" onSubmit={(e) => { e.preventDefault();
                            void act.run(() => msspApi.addCredential(orgId, { purpose: 'vms_scan', ...f }), 'Stored. The secret will not be shown again.')
                                .then((r) => { if (r) { setF({ ...f, name: '', username: '', secret: '' }); creds.reload(); } }); }}>
                            <Field label="Kind"><select className={inputCls} value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value as typeof f.kind })}>
                                {KINDS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></Field>
                            <Field label="Name"><TextInput required minLength={3} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
                            {f.kind !== 'snmp' && <Field label="Scan account"><TextInput required value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} /></Field>}
                            <Field label={f.kind === 'ssh_key' ? 'Private key' : f.kind === 'snmp_v3' ? 'SNMPv3 secret (JSON)' : f.kind === 'snmp' ? 'Community' : 'Password'}>
                                {f.kind === 'ssh_key' || f.kind === 'snmp_v3'
                                    ? <textarea required className={`${inputCls} font-mono text-[10px] h-20 w-72`} value={f.secret} onChange={(e) => setF({ ...f, secret: e.target.value })} />
                                    : <TextInput required type="password" autoComplete="new-password" value={f.secret} onChange={(e) => setF({ ...f, secret: e.target.value })} />}
                            </Field>
                            <button className={btn('primary')} type="submit" disabled={act.busy}>Store credential</button>
                        </form>
                    )}
                </>
            )}
        </Loaded>
    );
}
