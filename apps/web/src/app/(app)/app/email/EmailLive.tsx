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
                                <p className="text-[11px] text-foreground-muted break-all">{x.sender} → {x.recipient}</p></div> },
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
                    <p className="flex items-center gap-2"><StatusPill tone={res.status === 'healthy' ? 'good' : res.status === 'warning' ? 'warning' : 'critical'} label={`${res.status} · ${res.score}/100`} />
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
