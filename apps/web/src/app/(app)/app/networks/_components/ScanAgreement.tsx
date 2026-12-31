'use client';

// The organization scanning agreement: read, name, email, accept once for every network of the organization. It is an agreement record, not a
// network access control: accepting connects nothing and the technical safeguards stay in force.
import { useCallback, useState } from 'react';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import { btn } from '@/components/features/vms/kit';
import { Field, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { vmsxApi } from '@/foundation/api/modules';

export function ScanAgreement({ orgId, can, onChange }: { orgId: string | null; can: (p: string) => boolean; onChange?: () => void }) {
    const act = useAction();
    const ag = useResource(useCallback(() => vmsxApi.agreement(orgId), [orgId]));
    const [name, setName] = useState('');
    const [email, setEmail] = useState('');
    const [agree, setAgree] = useState(false);
    const manage = can('vms:scope');
    const accept = (version: string) => act.run(async () => { await vmsxApi.acceptAgreement(orgId, { full_name: name.trim(), email: email.trim(), version, accept: true }); ag.reload(); onChange?.(); },
        'Agreement accepted. Registered networks are now discovered and assessed automatically.');
    const withdraw = () => act.run(async () => { await vmsxApi.withdrawAgreement(orgId); ag.reload(); onChange?.(); }, 'Agreement withdrawn. Scanning has stopped.');
    return (
        <Loaded title="Scanning agreement" hint="Accepted once for the whole organization. It is not a network permission: connecting a network is separate" data={ag.data} error={ag.error} reload={ag.reload} testid="scan-agreement">
            {(d) => (
                <Card>
                    <SectionTitle title={d.title} hint={`Version ${d.version}`} />
                    {d.accepted && d.current ? (
                        <div className="mt-2 text-xs space-y-2" data-testid="agreement-accepted">
                            <p><StatusPill tone={d.outdated ? 'warning' : 'good'} label={d.outdated ? 'Newer version available' : 'Accepted'} /> by {d.current.full_name} ({d.current.email}) on {fmt(d.current.accepted_at)}, version {d.current.version}.</p>
                            <p className="text-foreground-muted">Networks you register are discovered and assessed automatically. Withdraw the agreement to stop all scanning at once.</p>
                            {manage && <button className={btn('secondary', 'md')} disabled={act.busy} onClick={() => void withdraw()} data-testid="agreement-withdraw">Withdraw agreement</button>}
                        </div>
                    ) : (
                        <div className="mt-2">
                            <pre className="whitespace-pre-wrap text-xs rounded-md border border-border bg-card p-3 max-h-64 overflow-auto" data-testid="agreement-text">{d.text}</pre>
                            {manage ? (
                                <>
                                    <div className="mt-3 flex flex-wrap items-end gap-3">
                                        <Field label="Full name"><TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={200} data-testid="agreement-name" /></Field>
                                        <Field label="Email address"><TextInput value={email} onChange={(e) => setEmail(e.target.value)} maxLength={320} data-testid="agreement-email" /></Field>
                                    </div>
                                    <label className="mt-3 flex items-start gap-2 text-xs max-w-2xl"><input type="checkbox" checked={agree} onChange={(e) => setAgree(e.target.checked)} data-testid="agreement-accept" />
                                        I have read this agreement and I am authorized to accept it on behalf of the organization.</label>
                                    <button className={`${btn('primary', 'md')} mt-3`} disabled={act.busy || name.trim().length < 2 || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email.trim()) || !agree} onClick={() => void accept(d.version)} data-testid="agreement-submit">Accept agreement</button>
                                </>
                            ) : <p className="mt-2 text-xs text-foreground-muted">An administrator of your organization must accept this agreement before scanning can start.</p>}
                        </div>
                    )}
                </Card>
            )}
        </Loaded>
    );
}
