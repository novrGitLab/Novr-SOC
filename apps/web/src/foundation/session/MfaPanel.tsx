'use client';

// Two-factor sign-in management on the account page: status, enrolment (secret shown once), recovery codes (shown once) and disabling.
// Every call is the existing /auth/mfa API; nothing is stored in the browser.
import { useCallback, useState } from 'react';
import { btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { request } from '@/foundation/api/client';
import { useAction } from '@/foundation/ui/module';
import { Field, TextInput } from '@/foundation/ui/pilot';
import { ApiErrorState, LoadingState } from '@/foundation/ui/states';
import { useResource } from '@/foundation/ui/useResource';

const call = <T,>(path: string, method: 'GET' | 'POST', body?: unknown) => request<T>(path, { method, orgId: null, ...(body === undefined ? {} : { body }) });

export function MfaPanel() {
    const st = useResource(useCallback(() => call<Schemas['MfaStatus']>('/api/v1/auth/mfa', 'GET'), []));
    const act = useAction();
    const [enrol, setEnrol] = useState<Schemas['MfaEnrolmentStart'] | null>(null);
    const [codes, setCodes] = useState<string[] | null>(null);
    const [code, setCode] = useState('');
    const [password, setPassword] = useState('');
    const done = () => { setCode(''); setPassword(''); st.reload(); };
    return (
        <Card>
            <SectionTitle title="Two-factor sign-in" hint="An authenticator app code or a recovery code is required after your password" />
            <div className="mt-3 space-y-3" data-testid="mfa-panel">
                {act.notice}
                {st.error ? <ApiErrorState error={st.error} onRetry={st.reload} /> : !st.data ? <LoadingState label="Loading two-factor status" /> : (
                    <>
                        <p className="text-sm flex items-center gap-2"><StatusPill tone={st.data.enabled ? 'good' : 'warning'} label={st.data.enabled ? 'On' : 'Off'} />
                            {st.data.enabled ? `${st.data.recovery_codes_remaining} recovery code(s) left` : st.data.enrolment_pending ? 'Enrolment started, not confirmed' : 'Not enrolled'}</p>
                        {codes && (
                            <div className="rounded-lg border border-border p-3" data-testid="mfa-recovery-codes">
                                <p className="text-xs font-semibold">Recovery codes: shown once. Store them offline.</p>
                                <ul className="mt-2 grid grid-cols-2 gap-1 font-mono text-sm">{codes.map((c) => <li key={c}>{c}</li>)}</ul>
                                <button className={`${btn('secondary')} mt-2`} onClick={() => setCodes(null)}>I have stored them</button>
                            </div>
                        )}
                        {!st.data.enabled && !enrol && <button className={btn('primary')} disabled={act.busy} onClick={() => void act.run(() => call<Schemas['MfaEnrolmentStart']>('/api/v1/auth/mfa/enrol', 'POST')).then((r) => { if (r) setEnrol(r); })}>Set up two-factor sign-in</button>}
                        {enrol && !st.data.enabled && (
                            <div className="space-y-2">
                                <p className="text-xs">Add this account to an authenticator app with the secret below (shown once), then enter the 6-digit code.</p>
                                <p className="font-mono text-sm break-all select-all" data-testid="mfa-secret">{enrol.secret}</p>
                                <p className="font-mono text-[11px] break-all text-foreground-muted select-all">{enrol.otpauth_uri}</p>
                                <div className="flex items-end gap-2"><Field label="Code"><TextInput inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} /></Field>
                                    <button className={btn('primary')} disabled={act.busy || code.trim().length < 6}
                                        onClick={() => void act.run(() => call<Schemas['MfaRecoveryCodes']>('/api/v1/auth/mfa/enrol/confirm', 'POST', { code: code.trim() }), 'Two-factor sign-in is on.').then((r) => { if (r) { setCodes(r.recovery_codes); setEnrol(null); done(); } })}>Confirm</button></div>
                            </div>
                        )}
                        {st.data.enabled && (
                            <div className="space-y-3">
                                <div className="flex flex-wrap items-end gap-2">
                                    <Field label="Current authenticator code"><TextInput inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} /></Field>
                                    <button className={btn('secondary')} disabled={act.busy || code.trim().length < 6}
                                        onClick={() => void act.run(() => call<Schemas['MfaRecoveryCodes']>('/api/v1/auth/mfa/recovery-codes', 'POST', { code: code.trim() }), 'New recovery codes issued; the old ones no longer work.').then((r) => { if (r) { setCodes(r.recovery_codes); done(); } })}>New recovery codes</button>
                                </div>
                                <div className="flex flex-wrap items-end gap-2">
                                    <Field label="Password"><TextInput type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} /></Field>
                                    <button className={btn('secondary')} disabled={act.busy || !password || code.trim().length < 6}
                                        onClick={() => { if (window.confirm('Turn two-factor sign-in off for this account?')) void act.run(() => call('/api/v1/auth/mfa/disable', 'POST', { password, code: code.trim() }), 'Two-factor sign-in is off.').then((r) => { if (r !== undefined) done(); }); }}>Turn off</button>
                                </div>
                                <p className="text-[11px] text-foreground-muted">Turning it off needs your password and a current code.</p>
                            </div>
                        )}
                    </>
                )}
            </div>
        </Card>
    );
}
