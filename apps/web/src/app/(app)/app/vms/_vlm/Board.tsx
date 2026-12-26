'use client';

// The remediation board by stage, and the list of risk acceptances waiting for or holding a decision.
import Link from 'next/link';
import { useCallback, useState } from 'react';
import { PriorityBadge, Select, btn } from '@/components/features/vms/kit';
import { vlmApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { StateTag } from '@/foundation/ui/module';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';

const STAGES = [['', 'Every stage'], ['open', 'Open'], ['assigned', 'Assigned'], ['awaiting_approval', 'Awaiting approval'], ['in_progress', 'In progress'],
    ['fix_reported', 'Fix reported'], ['awaiting_verification', 'Awaiting verification'], ['verified', 'Verified'], ['closed', 'Closed'], ['risk_accepted', 'Risk accepted']] as const;

export function RemediationBoard() {
    const { orgId } = useSession();
    const [stage, setStage] = useState<(typeof STAGES)[number][0]>('');
    const board = useResource(useCallback(() => vlmApi.board(orgId, stage || undefined), [orgId, stage]));
    return (
        <Loaded title="Remediation board" hint={board.data ? `${board.data.overdue} overdue · ${Object.entries(board.data.by_stage).map(([k, v]) => `${v} ${k.replace(/_/g, ' ')}`).join(' · ')}` : undefined}
            data={board.data} error={board.error} reload={board.reload} testid="vlm-board"
            action={<Select label="Stage" options={STAGES} value={stage} onChange={setStage} />}>
            {(d) => (
                <DataTable rows={d.items} rowKey={(r) => r.task_id} empty="No remediation tasks in this stage." columns={[
                    { key: 'p', header: 'Priority', render: (r) => <PriorityBadge priority={r.priority} /> },
                    { key: 'f', header: 'Finding', render: (r) => <Link className="font-semibold text-purple hover:underline" href={`/app/vms/findings/${r.finding_id}`}>{r.title}<span className="block text-[11px] font-normal text-foreground-muted">{r.host}</span></Link> },
                    { key: 's', header: 'Stage', render: (r) => <StateTag state={r.stage} /> },
                    { key: 'o', header: 'Owner', render: (r) => <span className="text-xs">{r.owner_label || 'Unassigned'}</span> },
                    { key: 'a', header: 'Approval', className: 'hidden md:table-cell', render: (r) => <span className="text-xs">{r.approval_state.replace(/_/g, ' ')}</span> },
                    { key: 'd', header: 'Due', render: (r) => <span className={`text-xs ${r.overdue ? 'text-red font-semibold' : ''}`}>{fmt(r.due_at)}{r.overdue && ' · overdue'}</span> },
                ]} />
            )}
        </Loaded>
    );
}

export function AcceptancesPanel() {
    const { orgId } = useSession();
    const list = useResource(useCallback(() => vlmApi.acceptances(orgId), [orgId]));
    return (
        <Loaded title="Risk acceptances" hint="A finding is accepted only by an approval from a second person, with an expiry" data={list.data} error={list.error} reload={list.reload} testid="vlm-acceptances">
            {(d) => (
                <DataTable rows={d} rowKey={(a) => a.id} empty="No risk acceptance has been requested." columns={[
                    { key: 'f', header: 'Finding', render: (a) => <Link className="text-purple hover:underline" href={`/app/vms/findings/${a.finding_id}`}>Open finding</Link> },
                    { key: 's', header: 'State', render: (a) => <StateTag state={a.state} /> },
                    { key: 'j', header: 'Justification', render: (a) => <span className="text-xs">{a.justification}</span> },
                    { key: 'r', header: 'Requested', className: 'hidden md:table-cell', render: (a) => <span className="text-xs">{a.requested_label} · {fmt(a.requested_at)}</span> },
                    { key: 'e', header: 'Expires', render: (a) => <span className="text-xs">{fmt(a.expires_at)}</span> },
                    { key: 'x', header: '', render: (a) => <span className="text-xs text-foreground-muted">{a.decided_label && `${a.decided_label}: ${a.decision_note}`}</span> },
                ]} />
            )}
        </Loaded>
    );
}

export { btn };
