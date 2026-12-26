'use client';

// One finding, in two layers: what a client reader needs (what it is, why it matters here, what to do) and what an engineer needs
// (checks, CVEs, evidence per source, the explained risk and the full timeline). Remediation approvals and risk acceptance live here.
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useCallback, useState } from 'react';
import { Bug } from 'lucide-react';
import { PageHeader, PriorityBadge, SeverityBadge, Tag, Timeline, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { vlmApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { StateTag, useAction } from '@/foundation/ui/module';
import { DataTable, Field, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';

type Detail = Schemas['VlmFindingDetail'];

export default function FindingPage() {
    const { id } = useParams<{ id: string }>();
    const { orgId } = useSession();
    const d = useResource(useCallback(() => vlmApi.finding(orgId, id), [orgId, id]));
    return (
        <>
            <PageHeader title={d.data?.title ?? 'Finding'} icon={Bug} description={d.data ? `${d.data.host}${d.data.technical.port ? `:${d.data.technical.port}` : ''}` : undefined}
                actions={<Link className={btn('ghost')} href="/app/vms/findings">All findings</Link>} />
            <Loaded title="Finding" data={d.data} error={d.error} reload={d.reload} testid="vlm-finding">
                {(f) => (
                    <div className="space-y-4">
                        <div className="flex flex-wrap items-center gap-2"><PriorityBadge priority={f.priority} /><SeverityBadge severity={f.severity} /><StateTag state={f.status} />
                            {f.asset_id && <Link className="text-xs text-purple hover:underline" href={`/app/vms/surface/${f.asset_id}`}>Asset: {f.asset_name || f.host}</Link>}</div>
                        <Human f={f} />
                        <RiskPanel f={f} />
                        <Technical f={f} />
                        <Evidence f={f} />
                        <Actions f={f} reload={d.reload} />
                        <Card><SectionTitle title="Timeline" /><div className="mt-3">
                            <Timeline items={f.timeline.map((t, i) => ({ id: `${i}-${t.kind}`, at: t.at, title: t.kind.replace(/_/g, ' '), meta: t.actor || undefined, body: t.detail || undefined }))} />
                        </div></Card>
                    </div>
                )}
            </Loaded>
        </>
    );
}

function Human({ f }: { f: Detail }) {
    const h = f.human;
    return (
        <Card><SectionTitle title="In plain words" hint={h.urgency} />
            <div className="mt-3 space-y-2 text-sm" data-testid="vlm-human">
                <p className="font-semibold">{h.headline}</p>
                <p><span className="font-semibold">Why it matters: </span>{h.why_it_matters}</p>
                <p><span className="font-semibold">What to do: </span>{h.what_to_do}</p>
                <p className="text-xs text-foreground-muted">Affected: {h.affected}</p>
            </div>
        </Card>
    );
}

function RiskPanel({ f }: { f: Detail }) {
    const r = f.risk;
    return (
        <Card><SectionTitle title="Why this priority" hint={`Formula ${r.formula_version}: ${r.applied ? 'applied to the stored score' : `shown beside the stored score (${r.stored_score}, ${r.stored_priority})`}`} />
            <div className="mt-3 space-y-3" data-testid="vlm-risk">
                <p className="text-sm">Score <span className="font-semibold">{r.score}</span> · priority <PriorityBadge priority={r.priority} /> · base {r.base}
                    {r.cvss != null && ` · CVSS ${r.cvss}`}{r.epss != null && ` · EPSS ${r.epss}`}{r.kev && ' · known exploited (KEV)'} · {r.exploitability.replace(/_/g, ' ')} · {r.exposure} exposure · {r.asset_criticality} criticality</p>
                <DataTable rows={r.factors} rowKey={(x) => x.key} empty="No factors beyond the base score." columns={[
                    { key: 'l', header: 'Factor', render: (x) => <span className="font-semibold">{x.label}</span> },
                    { key: 'v', header: 'Value', render: (x) => <span className="text-xs">{x.value}</span> },
                    { key: 'p', header: 'Points', render: (x) => <span className={x.points < 0 ? 'text-green' : ''}>{x.points > 0 ? `+${x.points}` : x.points}</span> },
                    { key: 's', header: 'Source', render: (x) => <span className="text-xs text-foreground-muted">{x.source}{x.note && ` · ${x.note}`}</span> },
                ]} />
                {r.missing.length > 0 && <p className="text-xs text-foreground-muted">Not available, so not counted: {r.missing.join('; ')}</p>}
            </div>
        </Card>
    );
}

function Technical({ f }: { f: Detail }) {
    const t = f.technical;
    return (
        <Card><SectionTitle title="Technical detail" />
            <dl className="mt-3 grid grid-cols-2 md:grid-cols-4 gap-3 text-sm" data-testid="vlm-technical">
                <div><dt className="text-[11px] uppercase text-foreground-muted">Detection</dt><dd>{t.detection_state.replace(/_/g, ' ')}</dd></div>
                <div><dt className="text-[11px] uppercase text-foreground-muted">Confirmed by authenticated scan</dt><dd>{t.authenticated_confirmation ? 'Yes' : 'No'}</dd></div>
                <div><dt className="text-[11px] uppercase text-foreground-muted">First / last seen</dt><dd className="text-xs">{fmt(t.first_seen_at)}<br />{fmt(t.last_seen_at)}</dd></div>
                <div><dt className="text-[11px] uppercase text-foreground-muted">Occurrences</dt><dd>{t.occurrences}</dd></div>
                <div className="col-span-2"><dt className="text-[11px] uppercase text-foreground-muted">CVEs</dt><dd className="flex flex-wrap gap-1">{t.cves.length ? t.cves.map((c) => <Tag key={c}>{c}</Tag>) : '—'}</dd></div>
                <div className="col-span-2"><dt className="text-[11px] uppercase text-foreground-muted">Sources and checks</dt><dd className="flex flex-wrap gap-1">{t.sources.map((s) => <Tag key={s} strong>{s}</Tag>)}{t.check_ids.map((c) => <Tag key={c}>{c}</Tag>)}</dd></div>
            </dl>
        </Card>
    );
}

function Evidence({ f }: { f: Detail }) {
    return (
        <Card><SectionTitle title="Evidence by source" hint="What each engine reported, kept separately; sources are never merged into one claim" />
            <div className="mt-3 space-y-2" data-testid="vlm-evidence">
                {f.evidence.length === 0 && <p className="text-sm text-foreground-muted">No per-source evidence is recorded for this finding.</p>}
                {f.evidence.map((e) => (
                    <details key={e.id} className="rounded-lg border border-border p-3 text-sm">
                        <summary className="cursor-pointer font-semibold">{e.source} <span className="font-normal text-xs text-foreground-muted">· {e.engine}{e.authenticated ? ' · authenticated' : ''}{e.qod != null ? ` · quality of detection ${e.qod}` : ''} · {fmt(e.observed_at)}</span></summary>
                        <p className="mt-2">{e.summary}</p>
                        {e.detail && <pre className="mt-2 whitespace-pre-wrap break-words text-xs bg-card-muted rounded p-2 max-h-64 overflow-auto">{e.detail}</pre>}
                        {e.solution && <p className="mt-2 text-xs"><span className="font-semibold">Solution: </span>{e.solution}</p>}
                    </details>
                ))}
            </div>
        </Card>
    );
}

function Actions({ f, reload }: { f: Detail; reload: () => void }) {
    const { orgId, can } = useSession();
    const act = useAction();
    const [note, setNote] = useState('');
    const [owner, setOwner] = useState('');
    const [just, setJust] = useState('');
    const [days, setDays] = useState(90);
    const go = (fn: () => Promise<unknown>, ok: string) => void act.run(fn, ok).then((r) => { if (r !== undefined) { setNote(''); reload(); } });
    const ok = note.trim().length >= 3;
    const a = f.acceptance;
    return (
        <Card><SectionTitle title="Remediation and risk acceptance" hint={`Owner: ${f.owner_label || 'unassigned'} · approval: ${f.approval_state.replace(/_/g, ' ')}${f.due_at ? ` · due ${fmt(f.due_at)}` : ''}`} />
            <div className="mt-3 space-y-4" data-testid="vlm-actions">
                {act.notice}
                {can('vms:manage') && (
                    <div className="flex flex-wrap items-end gap-2">
                        <Field label="Owner"><TextInput value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="Team or person" /></Field>
                        <button className={btn('secondary')} disabled={act.busy || !owner.trim()} onClick={() => go(() => vlmApi.assign(orgId, f.id, { owner_label: owner.trim(), assignee_id: null, note: '' }), 'Owner set.')}>Set owner</button>
                    </div>
                )}
                <Field label="Note (at least 3 characters; recorded in the audit trail)"><TextInput value={note} onChange={(e) => setNote(e.target.value)} /></Field>
                <div className="flex flex-wrap gap-2">
                    {can('vms:manage') && <button className={btn('secondary')} disabled={act.busy || !ok} onClick={() => go(() => vlmApi.requestApproval(orgId, f.id, note.trim()), 'Approval requested.')}>Ask for approval to remediate</button>}
                    {can('vms:scope') && f.approval_state === 'requested' && <>
                        <button className={btn('primary')} disabled={act.busy || !ok} onClick={() => go(() => vlmApi.decideApproval(orgId, f.id, true, note.trim()), 'Approved.')}>Approve plan</button>
                        <button className={btn('secondary')} disabled={act.busy || !ok} onClick={() => go(() => vlmApi.decideApproval(orgId, f.id, false, note.trim()), 'Rejected.')}>Reject plan</button></>}
                    {can('vms:manage') && <button className={btn('secondary')} disabled={act.busy || !ok} onClick={() => go(() => vlmApi.reportFix(orgId, f.id, note.trim()), 'Fix reported: a later scan verifies it.')}>Report fix applied</button>}
                </div>
                <div className="border-t border-border pt-3 space-y-2">
                    <h3 className="text-sm font-semibold">Risk acceptance</h3>
                    {a && <p className="text-sm" data-testid="vlm-acceptance"><StateTag state={a.state} /> until {fmt(a.expires_at)} · requested by {a.requested_label || 'unknown'} {fmt(a.requested_at)}
                        <span className="block text-xs text-foreground-muted">{a.justification}{a.compensating_controls && ` Compensating controls: ${a.compensating_controls}`}</span></p>}
                    {a && a.state === 'pending' && can('vms:scope') && <div className="flex gap-2">
                        <button className={btn('primary')} disabled={act.busy || !ok} onClick={() => go(() => vlmApi.decideAcceptance(orgId, a.id, true, note.trim()), 'Risk accepted until its expiry.')}>Approve acceptance</button>
                        <button className={btn('secondary')} disabled={act.busy || !ok} onClick={() => go(() => vlmApi.decideAcceptance(orgId, a.id, false, note.trim()), 'Acceptance rejected.')}>Reject</button></div>}
                    {a && a.state === 'approved' && can('vms:scope') && <button className={btn('secondary')} disabled={act.busy || !ok} onClick={() => go(() => vlmApi.revokeAcceptance(orgId, a.id, note.trim()), 'Acceptance ended.')}>End acceptance now</button>}
                    {(!a || ['rejected', 'expired', 'revoked'].includes(a.state)) && can('vms:manage') && (
                        <div className="flex flex-wrap items-end gap-2">
                            <Field label="Justification (at least 10 characters)"><TextInput value={just} onChange={(e) => setJust(e.target.value)} className="w-72" /></Field>
                            <Field label="Valid days"><TextInput type="number" min={1} max={365} value={days} onChange={(e) => setDays(Number(e.target.value))} className="w-20" /></Field>
                            <button className={btn('secondary')} disabled={act.busy || just.trim().length < 10}
                                onClick={() => go(() => vlmApi.requestAcceptance(orgId, f.id, { justification: just.trim(), compensating_controls: '', valid_days: days }), 'Acceptance requested: a different person must approve it.')}>Request acceptance</button>
                        </div>)}
                </div>
            </div>
        </Card>
    );
}
