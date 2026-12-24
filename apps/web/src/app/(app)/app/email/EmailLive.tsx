'use client';

// Email Security, live parts: threats reported by the connected providers (Microsoft 365 / Google Workspace, metadata
// only), each with its explainable risk; triage and case promotion; and the SPF / DKIM / DMARC / MX check of a domain.
import Link from 'next/link';
import { useCallback, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Tag, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill, type Tone } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { msspApi } from '@/foundation/api/mssp';
import { useSession } from '@/foundation/session/SessionProvider';
import { useAction } from '@/foundation/ui/module';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';

const RISK_TONE: Record<string, Tone> = { critical: 'critical', high: 'serious', medium: 'warning', low: 'neutral', informational: 'neutral' };

export function EmailThreats() {
    const { orgId, can } = useSession();
    const router = useRouter();
    const act = useAction();
    const ev = useResource(useCallback(() => msspApi.emailEvents(orgId), [orgId]));
    return (
        <Loaded title="Email threats" hint="Detections from the connected mail providers (message metadata only; NovrSOC never reads mailboxes)"
            data={ev.data} error={ev.error} reload={ev.reload} testid="email-threats">
            {(d) => (
                <>
                    {act.notice}
                    {d.state === 'no_connector' && <p className="text-sm text-foreground-muted mb-2">No mail provider is connected.
                        {' '}<Link className="underline" href="/app/integrations">Connect Microsoft 365 or Google Workspace</Link>.</p>}
                    <div className="max-h-[30rem] overflow-y-auto">
                        <DataTable rows={d.items} rowKey={(x) => x.id} empty={d.state === 'no_connector' ? 'No provider connected.' : 'No email threat reported.'} columns={[
                            { key: 't', header: 'Received', render: (x) => <span className="text-xs">{fmt(x.received_at)}</span> },
                            { key: 's', header: 'Message', render: (x) => <div className="min-w-0 max-w-md">
                                <p className="font-semibold break-words line-clamp-2">{x.subject || '(no subject)'}</p>
                                <p className="text-[11px] text-foreground-muted break-all">{x.sender} â†’ {x.recipient}</p></div> },
                            { key: 'c', header: 'Detection', render: (x) => <span className="flex flex-wrap gap-1">{x.categories.map((c) => <Tag key={c}>{c}</Tag>)}</span> },
                            { key: 'a', header: 'Action', className: 'hidden md:table-cell', render: (x) => <span className="text-xs">{x.action}<span className="block text-foreground-muted">{x.action_by}</span></span> },
                            { key: 'r', header: 'Risk', render: (x) => <span title={x.risk_signals.map((s) => `${String(s.label)} (+${String(s.points)})`).join('\n')}>
                                <StatusPill tone={RISK_TONE[x.risk] ?? 'neutral'} label={x.risk} /></span> },
                            { key: 'u', header: 'Links', className: 'hidden lg:table-cell', render: (x) => <span className="text-[11px] break-all">{x.urls.slice(0, 3).map((u) => String(u.domain)).join(', ')}</span> },
                            { key: 'st', header: 'Status', render: (x) => <span className="text-xs">{x.status}
                                {x.alert_id && <Link className="block underline" href={`/app/alerts/${x.alert_id}`}>Alert</Link>}
                                {x.case_id && <Link className="block underline" href={`/app/cases/${x.case_id}`}>Case</Link>}
                                {!x.alert_id && !x.case_id && (x.risk === 'high' || x.risk === 'critical') && x.status === 'new'
                                    && <span className="block text-foreground-muted">queued for case qualification</span>}</span> },
                            { key: 'x', header: '', render: (x) => <div className="flex gap-1 flex-wrap">
                                {can('protection:manage') && x.status === 'new' && <button className={btn('ghost')} onClick={() => void act.run(() =>
                                    msspApi.triageEmail(orgId, x.id, { status: 'dismissed', note: 'Reviewed: benign' }), 'Dismissed.').then(() => ev.reload())}>Dismiss</button>}
                                {x.case_id ? <Link className={btn('ghost')} href={`/app/cases/${x.case_id}`}>Open case</Link>
                                    : can('cases:write') && <button className={btn('ghost')} onClick={() => void act.run(() => msspApi.emailCase(orgId, x.id), 'Case opened.')
                                        .then((r) => r && router.push(`/app/cases/${r.case_id}`))}>Investigate</button>}
                            </div> },
                        ]} />
                    </div>
                </>
            )}
        </Loaded>
    );
}

export function DomainCheck({ domainId, domain }: { domainId: string; domain: string }) {
    const { orgId, can } = useSession();
    const act = useAction();
    const [res, setRes] = useState<Schemas['EmailDomainCheck'] | null>(null);
    const load = () => void act.run(() => msspApi.lastCheck(orgId, domainId)).then((r) => r && setRes(r));
    const run = () => void act.run(() => msspApi.checkDomain(orgId, domainId), 'Checked.').then((r) => r && setRes(r));
    return (
        <Card>
            <SectionTitle title={`Authentication of ${domain}`} hint="SPF, DKIM (known selectors), DMARC and MX over DNS"
                action={<div className="flex gap-1"><button className={btn('ghost')} onClick={load}>Last result</button>
                    {can('protection:manage') && <button className={btn('secondary')} disabled={act.busy} onClick={run}>Check now</button>}</div>} />
            {act.notice}
            {res && (
                <div className="mt-3 grid gap-2 text-xs">
                    <p className="flex items-center gap-2"><StatusPill tone={res.status === 'healthy' ? 'good' : res.status === 'warning' ? 'warning' : 'critical'} label={`${res.status} Â· ${res.score}/100`} />
                        <span className="text-foreground-muted">checked {fmt(res.checked_at)}</span></p>
                    {(['spf', 'dmarc'] as const).map((k) => {
                        const r = res[k] as { record?: string | null; errors?: string[]; warnings?: string[]; recommendations?: string[] };
                        return (
                            <div key={k} className="border border-border rounded-lg p-2 min-w-0">
                                <p className="font-semibold uppercase">{k}</p>
                                <p className="font-mono text-[11px] break-all max-h-24 overflow-y-auto">{r.record || 'not published'}</p>
                                {[...(r.errors ?? []), ...(r.warnings ?? [])].map((m, i) => <p key={i} className="text-red break-words">{m}</p>)}
                                {(r.recommendations ?? []).map((m, i) => <p key={i} className="text-foreground-muted break-words">{m}</p>)}
                            </div>
                        );
                    })}
                    <p>DKIM selectors found: {res.dkim.length ? res.dkim.map((d) => <Tag key={String(d.selector)}>{String(d.selector)}</Tag>) : <em>none{res.dkim_note ? ` (${res.dkim_note})` : ''}</em>}</p>
                    <p className="break-all">MX: {res.mx.join(', ') || 'none'}</p>
                </div>
            )}
        </Card>
    );
}

const OUTCOME_TONE: Record<string, Tone> = { confirmed: 'serious', no_result: 'neutral', timeout: 'warning', unavailable: 'warning' };
const OUTCOME_TEXT: Record<string, string> = { confirmed: 'Confirmed', no_result: 'No result', timeout: 'Timed out', unavailable: 'Check unavailable' };

/** Related phishing messages grouped by a strong shared key. Each message keeps its own recipient, alert and evidence. */
export function EmailInvestigations() {
    const { orgId, can } = useSession();
    const router = useRouter();
    const act = useAction();
    const [open, setOpen] = useState<string | null>(null);
    const list = useResource(useCallback(() => msspApi.emailInvestigations(orgId), [orgId]));
    const detail = useResource(useCallback(() => (open ? msspApi.emailInvestigation(orgId, open) : Promise.resolve(null)), [orgId, open]));
    return (
        <Loaded title="Investigations" hint="Related messages grouped by a tracked phishing domain, a suspicious DMARC source, or a link sent to several recipients"
            data={list.data} error={list.error} reload={list.reload} testid="email-investigations">
            {(d) => (
                <>
                    {act.notice}
                    <DataTable rows={d.items} rowKey={(x) => x.id} empty="No related messages have been grouped yet." columns={[
                        { key: 't', header: 'Investigation', render: (x) => <div className="min-w-0 max-w-md"><p className="font-semibold break-words">{x.title}</p>
                            <p className="text-[11px] text-foreground-muted">{x.kind.replace(/_/g, ' ')} · last seen {fmt(x.last_seen_at)}</p></div> },
                        { key: 'm', header: 'Messages', render: (x) => <span className="text-xs">{x.message_count} to {x.recipient_count} recipient(s)</span> },
                        { key: 's', header: 'Status', render: (x) => <Tag>{x.status}</Tag> },
                        { key: 'x', header: '', render: (x) => <div className="flex gap-1 flex-wrap">
                            <button className={btn('ghost')} onClick={() => setOpen(open === x.id ? null : x.id)}>{open === x.id ? 'Hide' : 'Evidence'}</button>
                            {x.case_id ? <Link className={btn('ghost')} href={`/app/cases/${x.case_id}`}>Open case</Link>
                                : can('cases:write') && <button className={btn('ghost')} onClick={() => void act.run(() => msspApi.investigationCase(orgId, x.id), 'Case opened.')
                                    .then((r) => r && router.push(`/app/cases/${r.case_id}`))}>Open case</button>}
                            {can('protection:manage') && x.status === 'open' && <button className={btn('ghost')} onClick={() => void act.run(() =>
                                msspApi.investigationStatus(orgId, x.id, { status: 'dismissed', note: 'Reviewed: not malicious' }), 'Dismissed.').then(() => list.reload())}>Dismiss</button>}
                        </div> },
                    ]} />
                    {open && detail.data && (
                        <div className="mt-3 grid gap-3 md:grid-cols-2" data-testid="investigation-detail">
                            <div className="min-w-0"><p className="text-xs font-semibold mb-1">Messages (one per recipient)</p>
                                <ul className="text-xs space-y-1 max-h-60 overflow-y-auto">{detail.data.messages.map((m) => (
                                    <li key={m.event_id} className="border border-border rounded p-2 break-words">{m.recipient} · {m.risk} · {m.action}
                                        <span className="block text-foreground-muted">{m.sender} · {fmt(m.received_at)}</span></li>))}</ul></div>
                            <div className="min-w-0"><p className="text-xs font-semibold mb-1">Correlation checks</p>
                                <ul className="text-xs space-y-1 max-h-60 overflow-y-auto">{detail.data.lookups.map((l, i) => (
                                    <li key={i} className="flex items-center gap-2 flex-wrap"><StatusPill tone={OUTCOME_TONE[l.outcome] ?? 'neutral'} label={OUTCOME_TEXT[l.outcome] ?? l.outcome} />
                                        <span className="break-all">{l.kind.replace(/_/g, ' ')}: {l.subject}</span></li>))}</ul>
                                <p className="text-xs font-semibold mt-2 mb-1">Provider state</p>
                                <ul className="text-xs">{detail.data.providers.map((p) => <li key={p.provider} className="break-words">{p.provider}: {p.status}{p.last_error ? ` (${p.last_error})` : ''}</li>)}</ul></div>
                            <div className="md:col-span-2 min-w-0"><p className="text-xs font-semibold mb-1">Timeline</p>
                                <ol className="text-xs space-y-1 max-h-48 overflow-y-auto">{detail.data.timeline.map((t, i) => (
                                    <li key={i}>{fmt(t.occurred_at)} · {t.kind.replace(/_/g, ' ')} · {t.actor}</li>))}</ol></div>
                        </div>
                    )}
                </>
            )}
        </Loaded>
    );
}
