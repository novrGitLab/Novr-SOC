'use client';

// Account security beyond sign-in: your active sessions (sign out the others), notification choices and the security events on your own account.
// Sessions record when they started and expire; the device and address are not recorded, so none is shown.
import { useCallback } from 'react';
import { btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { request } from '@/foundation/api/client';
import { useAction } from '@/foundation/ui/module';
import { fmtDateTime } from '@/foundation/ui/sources';
import { ApiErrorState, LoadingState } from '@/foundation/ui/states';
import { useResource } from '@/foundation/ui/useResource';

const A = '/api/v1/account';

export function AccountSecurity() {
    const sessions = useResource(useCallback(() => request<Schemas['SessionList']>(`${A}/sessions`, { orgId: null }), []));
    const prefs = useResource(useCallback(() => request<Schemas['NotificationPrefs']>(`${A}/notification-preferences`, { orgId: null }), []));
    const hist = useResource(useCallback(() => request<Schemas['SecurityHistory']>(`${A}/security-history?limit=25`, { orgId: null }), []));
    const act = useAction();
    const savePrefs = (next: Schemas['NotificationPrefs']) => void act.run(() => request<Schemas['NotificationPrefs']>(`${A}/notification-preferences`, { method: 'PUT', orgId: null, body: next }), 'Notification choices saved.').then(() => prefs.reload());
    return (
        <>
            {act.notice}
            <Card data-testid="account-sessions">
                <SectionTitle title="Active sessions" hint={sessions.data?.note}
                    action={sessions.data && sessions.data.items.length > 1 ? <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => request<Schemas['SessionsRevoked']>(`${A}/sessions/revoke-others`, { method: 'POST', orgId: null }), (r) => `Signed out ${r.revoked} other session(s).`).then(() => sessions.reload())}>Sign out all others</button> : undefined} />
                {sessions.error ? <ApiErrorState error={sessions.error} onRetry={sessions.reload} /> : !sessions.data ? <LoadingState label="Loading sessions" /> : (
                    <ul className="mt-3 divide-y divide-border text-sm">{sessions.data.items.map((s) => (
                        <li key={s.id} className="py-2 flex flex-wrap items-center gap-2">
                            {s.current && <StatusPill tone="good" label="This session" />}
                            <span>Started {fmtDateTime(s.created_at)}</span><span className="text-xs text-foreground-muted">expires {fmtDateTime(s.expires_at)}</span>
                            {!s.current && <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => request<Schemas['SessionsRevoked']>(`${A}/sessions/${s.id}`, { method: 'DELETE', orgId: null }), 'Session signed out.').then(() => sessions.reload())}>Sign out</button>}
                        </li>))}</ul>
                )}
            </Card>
            <Card data-testid="account-notification-prefs">
                <SectionTitle title="Notification choices" hint="Applies to report delivery. Security notices are always recorded." />
                {prefs.error ? <ApiErrorState error={prefs.error} onRetry={prefs.reload} /> : !prefs.data ? <LoadingState label="Loading choices" /> : (
                    <div className="mt-3 space-y-2 text-sm">
                        <label className="flex items-center gap-2"><input type="checkbox" checked={prefs.data.in_app_enabled} onChange={(e) => savePrefs({ ...prefs.data!, in_app_enabled: e.target.checked })} /> In-app notifications</label>
                        <label className="flex items-center gap-2"><input type="checkbox" checked={prefs.data.email_enabled} onChange={(e) => savePrefs({ ...prefs.data!, email_enabled: e.target.checked })} /> Email (a link, never the report itself)</label>
                    </div>
                )}
            </Card>
            <Card data-testid="account-security-history">
                <SectionTitle title="Security history" hint="Sign-ins, password and two-factor changes, and session actions on your account" />
                {hist.error ? <ApiErrorState error={hist.error} onRetry={hist.reload} /> : !hist.data ? <LoadingState label="Loading history" /> : hist.data.items.length === 0 ? <p className="mt-3 text-sm text-foreground-muted">No events recorded.</p> : (
                    <ul className="mt-3 divide-y divide-border text-sm">{hist.data.items.map((e, i) => (
                        <li key={`${e.occurred_at}-${i}`} className="py-1.5 flex flex-wrap items-center gap-2"><span className="text-xs text-foreground-muted w-40">{fmtDateTime(e.occurred_at)}</span>
                            <span>{e.action.toLowerCase().replace(/_/g, ' ')}</span><StatusPill tone={e.outcome === 'success' ? 'good' : 'warning'} label={e.outcome} />{e.ip && <span className="text-xs text-foreground-muted">{e.ip}</span>}</li>))}</ul>
                )}
            </Card>
        </>
    );
}
