'use client';

// One scan run: its stages in order, what each engine did, and the findings and hosts the run produced.
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useCallback } from 'react';
import { ScanSearch } from 'lucide-react';
import { PageHeader, btn } from '@/components/features/vms/kit';
import { vlmApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { StateTag, useAction } from '@/foundation/ui/module';
import { Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';
import { StageTable, profileLabel } from '../../_vlm/RunsPanel';

export default function ScanRunPage() {
    const { runId } = useParams<{ runId: string }>();
    const { orgId, can } = useSession();
    const run = useResource(useCallback(() => vlmApi.run(orgId, runId), [orgId, runId]));
    const act = useAction();
    const live = run.data && (run.data.state === 'queued' || run.data.state === 'running');
    return (
        <>
            <PageHeader title={run.data ? `${profileLabel(run.data.profile)} scan` : 'Scan run'} icon={ScanSearch}
                description="Each stage runs in order. A stage that cannot run says why; nothing is reported as done without a result."
                actions={<><Link className={btn('ghost')} href="/app/vms/scans">All scans</Link>
                    {live && can('vms:scan') && <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => vlmApi.cancelRun(orgId, runId), 'Cancelled.').then(() => run.reload())}>Cancel run</button>}
                    <button className={btn('ghost')} onClick={run.reload}>Refresh</button></>} />
            {act.notice}
            <Loaded title="Run" data={run.data} error={run.error} reload={run.reload} testid="vlm-run">
                {(r) => (
                    <div className="space-y-4">
                        <dl className="grid grid-cols-2 md:grid-cols-4 gap-3 text-sm">
                            <div><dt className="text-[11px] uppercase text-foreground-muted">State</dt><dd><StateTag state={r.state} /></dd></div>
                            <div><dt className="text-[11px] uppercase text-foreground-muted">Started</dt><dd>{fmt(r.created_at)}</dd></div>
                            <div><dt className="text-[11px] uppercase text-foreground-muted">Finished</dt><dd>{fmt(r.finished_at)}</dd></div>
                            <div><dt className="text-[11px] uppercase text-foreground-muted">Requested by</dt><dd>{r.requested_label || '—'}</dd></div>
                            <div><dt className="text-[11px] uppercase text-foreground-muted">Hosts discovered</dt><dd>{r.hosts_discovered}</dd></div>
                            <div><dt className="text-[11px] uppercase text-foreground-muted">Findings</dt><dd><Link className="text-purple hover:underline" href="/app/vms/findings">{r.findings_found}</Link></dd></div>
                            <div><dt className="text-[11px] uppercase text-foreground-muted">Authenticated</dt><dd>{r.authenticated ? 'Yes' : 'No'}</dd></div>
                            <div><dt className="text-[11px] uppercase text-foreground-muted">Targets</dt><dd className="font-mono text-xs break-all">{r.targets.join(', ')}</dd></div>
                        </dl>
                        <StageTable stages={r.stages} />
                    </div>
                )}
            </Loaded>
        </>
    );
}
