'use client';

// Endpoint remediation: approval-gated package upgrades executed by the NovrVMS Agent, and the processing state of agent submissions.
// Nothing runs before an approval by someone who holds response:approve; success is shown only after a reassessment confirms the fix.
import Link from 'next/link';
import { useCallback, useState } from 'react';
import { Wrench } from 'lucide-react';
import { PageHeader, Select, btn } from '@/components/features/vms/kit';
import { novrvmsApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { StateTag, useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';

const STATE = [['', 'All'], ['awaiting_approval', 'Awaiting approval'], ['approved', 'Approved'], ['scheduled', 'Scheduled'], ['running', 'Running'],
    ['verification_pending', 'Verification pending'], ['verified', 'Verified'], ['failed', 'Failed'], ['verification_failed', 'Verification failed'],
    ['rejected', 'Rejected'], ['cancelled', 'Cancelled'], ['expired', 'Expired']] as const;

export default function EndpointRemediationPage() {
    const { orgId, can } = useSession();
    const [state, setState] = useState<(typeof STATE)[number][0]>('');
    const [notes, setNotes] = useState<Record<string, string>>({});
    const [when, setWhen] = useState<Record<string, string>>({});
    const list = useResource(useCallback(() => novrvmsApi.remediation(orgId, { state }), [orgId, state]));
    const asm = useResource(useCallback(() => novrvmsApi.assessments(orgId, { limit: 25 }), [orgId]));
    const act = useAction();
    const refresh = () => { list.reload(); asm.reload(); };
    return (
        <>
            <PageHeader title="Endpoint remediation" icon={Wrench}
                description="Approve or reject proposed package upgrades. The endpoint collects an approved action at its next check-in, runs one narrowly defined upgrade, then is reassessed; the finding is verified only if the reassessment shows the fix." />
            {act.notice}
            <div className="flex flex-wrap gap-2"><Select label="State" options={STATE} value={state} onChange={setState} /></div>
            <Loaded title="Remediation actions" data={list.data} error={list.error} reload={list.reload} testid="endpoint-remediation">
                {(d) => <DataTable rows={d.items} rowKey={(a) => a.id} empty="No remediation actions." columns={[
                    { key: 's', header: 'State', render: (a) => <StateTag state={a.state} /> },
                    { key: 'f', header: 'Finding', render: (a) => <Link className="text-xs text-purple hover:underline" href="/app/vms/endpoint">{a.cve_id}<span className="block text-foreground-muted">{a.package} → {a.target_version} on {a.asset_name}</span></Link> },
                    { key: 'p', header: 'Preview', render: (a) => <span className="text-xs">{a.preview}</span> },
                    { key: 'w', header: 'Requested / decided', render: (a) => <span className="text-xs">{a.requested_label}<span className="block text-foreground-muted">{a.decided_label ? `${a.decided_label} · ${fmt(a.decided_at)}` : 'not decided'}{a.scheduled_for && ` · scheduled ${fmt(a.scheduled_for)}`}</span></span> },
                    { key: 'r', header: 'Result', render: (a) => <span className="text-xs">{a.finished_at ? `${fmt(a.finished_at)} · exit ${a.exit_code ?? '—'}${a.error_code && ` · ${a.error_code}`}` : a.started_at ? `started ${fmt(a.started_at)}` : '—'}{a.output_tail && <code className="block max-w-xs truncate" title={a.output_tail}>{a.output_tail}</code>}</span> },
                    { key: 'x', header: '', render: (a) => (
                        <span className="flex flex-wrap items-center gap-1">
                            {a.state === 'awaiting_approval' && can('response:approve') && <>
                                <TextInput aria-label="Decision note" placeholder="Note" value={notes[a.id] ?? ''} onChange={(e) => setNotes({ ...notes, [a.id]: e.target.value })} className="w-28" />
                                <TextInput aria-label="Schedule" type="datetime-local" value={when[a.id] ?? ''} onChange={(e) => setWhen({ ...when, [a.id]: e.target.value })} className="w-44" />
                                <button className={btn('primary')} disabled={act.busy} onClick={() => void act.run(() => novrvmsApi.decide(orgId, a.id, { approve: true, note: notes[a.id] ?? '', scheduled_for: when[a.id] ? new Date(when[a.id]).toISOString() : null }), 'Approved. The endpoint collects it at its next check-in.').then(refresh)}>Approve</button>
                                <button className={btn('ghost')} disabled={act.busy} onClick={() => void act.run(() => novrvmsApi.decide(orgId, a.id, { approve: false, note: notes[a.id] ?? '', scheduled_for: null }), 'Rejected.').then(refresh)}>Reject</button></>}
                            {['awaiting_approval', 'approved', 'scheduled'].includes(a.state) && can('vms:manage') && <button className={btn('ghost')} disabled={act.busy} onClick={() => void act.run(() => novrvmsApi.cancel(orgId, a.id), 'Cancelled.').then(refresh)}>Cancel</button>}
                            {['failed', 'verification_failed', 'expired'].includes(a.state) && can('vms:manage') && a.attempts < a.max_attempts && <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => novrvmsApi.retry(orgId, a.id), 'Retry proposed; it needs approval again.').then(refresh)}>Retry</button>}
                        </span>) },
                ]} />}
            </Loaded>
            <Loaded title="Agent submissions" hint="Received is not processed: the state below is the processing state." data={asm.data} error={asm.error} reload={asm.reload} testid="assessments">
                {(d) => <DataTable rows={d.items} rowKey={(a) => a.id} empty="No assessments received yet." columns={[
                    { key: 's', header: 'Processing', render: (a) => <StateTag state={a.state} /> },
                    { key: 'k', header: 'Assessment', render: (a) => <span className="text-xs">{a.kind} · {a.package_count} packages<span className="block text-foreground-muted">agent {a.agent_version || '—'}</span></span> },
                    { key: 't', header: 'Collected / processed', render: (a) => <span className="text-xs">{fmt(a.collected_at)}<span className="block text-foreground-muted">{a.processed_at ? fmt(a.processed_at) : 'not processed'}</span></span> },
                    { key: 'f', header: 'Findings', render: (a) => <span className="text-xs">{a.new_findings} new · {a.updated_findings} updated · {a.resolved_findings} closed{a.uncertain_matches > 0 && ` · ${a.uncertain_matches} uncertain`}{a.unsupported_packages > 0 && ` · ${a.unsupported_packages} unsupported`}</span> },
                    { key: 'e', header: 'Error', render: (a) => <span className="text-xs text-red">{a.error}{a.state === 'failed' && can('vms:manage') && <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => novrvmsApi.retryAssessment(orgId, a.id), 'Reprocessed.').then(refresh)}>Retry</button>}</span> },
                ]} />}
            </Loaded>
        </>
    );
}
