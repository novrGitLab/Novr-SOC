'use client';

// Scheduled reports: recurrence, recipients (members of this organization only) and the last outcome. Generation reuses the report API;
// a schedule runs with the permissions of the person who created it and is disabled if they lose the right to generate reports.
import { useCallback, useState } from 'react';
import { CalendarClock } from 'lucide-react';
import { EmptyState, PageHeader, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { useAction, TONE } from '@/foundation/ui/module';
import { Field, TextInput } from '@/foundation/ui/pilot';
import { fmtDateTime } from '@/foundation/ui/sources';
import { ApiErrorState, LoadingState } from '@/foundation/ui/states';
import { useResource } from '@/foundation/ui/useResource';
import { schedulesApi } from '../api';
import { TEMPLATES, type ReportTypeKey } from '../_ui/catalog';

const TYPES = TEMPLATES.filter((t) => t.type) as { type: ReportTypeKey; title: string }[];
const SELECT = 'rounded-md border border-border bg-background px-2 py-1.5 text-sm';

export default function SchedulesPage() {
    const { orgId, can } = useSession();
    const manage = can('reports:manage');
    const list = useResource(useCallback(() => schedulesApi.list(orgId), [orgId]));
    const people = useResource(useCallback(() => (manage ? schedulesApi.candidates(orgId) : Promise.resolve(null)), [orgId, manage]));
    const act = useAction();
    const [name, setName] = useState('');
    const [type, setType] = useState<ReportTypeKey>(TYPES[0]?.type ?? ('organization_summary' as ReportTypeKey));
    const [recurrence, setRecurrence] = useState<'daily' | 'weekly' | 'monthly'>('weekly');
    const [days, setDays] = useState('30');
    const [rcpt, setRcpt] = useState('');
    const [channel, setChannel] = useState<'in_app' | 'email'>('in_app');
    const create = () => void act.run(() => schedulesApi.create(orgId, {
        name: name.trim(), type, recurrence, period_days: Number(days), format: 'json',
        recipients: rcpt ? [{ user_id: rcpt, channel }] : [],
    }), 'Schedule created.').then((r) => { if (r) { setName(''); list.reload(); } });
    return (
        <>
            <PageHeader title="Scheduled reports" icon={CalendarClock} description="Recurring report generation for this organization." />
            {act.notice}
            {manage && (
                <Card data-testid="schedule-form">
                    <SectionTitle title="New schedule" />
                    <div className="mt-3 flex flex-wrap items-end gap-3">
                        <Field label="Name"><TextInput value={name} onChange={(e) => setName(e.target.value)} /></Field>
                        <Field label="Report"><select className={SELECT} value={type} onChange={(e) => setType(e.target.value as ReportTypeKey)}>{TYPES.map((t) => <option key={t.type} value={t.type}>{t.title}</option>)}</select></Field>
                        <Field label="Repeats"><select className={SELECT} value={recurrence} onChange={(e) => setRecurrence(e.target.value as typeof recurrence)}><option value="daily">Daily</option><option value="weekly">Weekly</option><option value="monthly">Monthly</option></select></Field>
                        <Field label="Period (days)"><TextInput inputMode="numeric" value={days} onChange={(e) => setDays(e.target.value.replace(/\D/g, ''))} /></Field>
                        <Field label="Recipient"><select className={SELECT} value={rcpt} onChange={(e) => setRcpt(e.target.value)}><option value="">None</option>{people.data?.items.map((m) => <option key={m.user_id} value={m.user_id}>{m.display_name || m.email}</option>)}</select></Field>
                        <Field label="Channel"><select className={SELECT} value={channel} onChange={(e) => setChannel(e.target.value as typeof channel)}><option value="in_app">In-app</option><option value="email">Email (link)</option></select></Field>
                        <button className={btn('primary')} disabled={act.busy || name.trim().length < 3 || !Number(days)} onClick={create}>Create schedule</button>
                    </div>
                </Card>
            )}
            <Card data-testid="schedule-list">
                <SectionTitle title="Schedules" />
                {list.error ? <ApiErrorState error={list.error} onRetry={list.reload} /> : !list.data ? <LoadingState label="Loading schedules" /> : list.data.items.length === 0 ? (
                    <EmptyState title="No schedules" body={manage ? 'Create one above.' : 'A report manager can schedule reports for this organization.'} />
                ) : (
                    <ul className="mt-3 divide-y divide-border">{list.data.items.map((s) => (
                        <li key={s.id} className="py-3 text-sm space-y-1">
                            <div className="flex flex-wrap items-center gap-2"><span className="font-medium">{s.name}</span>
                                <StatusPill tone={s.enabled ? 'good' : 'neutral'} label={s.enabled ? 'On' : 'Off'} />
                                <StatusPill tone={TONE[s.last_status] ?? 'neutral'} label={`last: ${s.last_status}`} />
                                <span className="text-xs text-foreground-muted">{s.recurrence} · {s.type} · {s.period_days} days · next {fmtDateTime(s.next_run_at)}</span></div>
                            {s.last_error && <p className="text-xs text-foreground-muted">{s.last_error}{s.consecutive_failures ? ` (${s.consecutive_failures} in a row)` : ''}</p>}
                            <p className="text-xs">Recipients: {s.recipients.length ? s.recipients.map((r) => `${r.display_name || r.email} (${r.channel})`).join(', ') : 'none'}</p>
                            {manage && (
                                <div className="flex flex-wrap gap-2">
                                    <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => schedulesApi.update(orgId, s.id, { enabled: !s.enabled }), s.enabled ? 'Schedule turned off.' : 'Schedule turned on.').then(() => list.reload())}>{s.enabled ? 'Turn off' : 'Turn on'}</button>
                                    <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => schedulesApi.runNow(orgId, s.id), 'Generated now.').then(() => list.reload())}>Run now</button>
                                    <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => schedulesApi.remove(orgId, s.id), 'Schedule deleted.').then(() => list.reload())}>Delete</button>
                                </div>
                            )}
                        </li>))}</ul>
                )}
            </Card>
        </>
    );
}
