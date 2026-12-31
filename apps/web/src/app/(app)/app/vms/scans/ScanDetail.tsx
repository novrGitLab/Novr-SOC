'use client';

// One scan in the shared floating overlay: what was requested, its real stages (timestamps and scanner reports only;
// nothing is simulated), the scanner's own progress and an ETA only when it can be computed, per-target outcomes with
// their reasons, and the authorized actions (cancel with a reason, retry).
import { customerText } from '@/foundation/ui/names';
import Link from 'next/link';
import { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Circle, CircleDashed, Loader2, MinusCircle, XCircle } from 'lucide-react';
import { ConfirmDialog, DetailOverlay, Tag, btn } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { useSession } from '@/foundation/session/SessionProvider';
import { fmt } from '@/foundation/ui/pilot';
import { useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { vmsxApi } from '@/foundation/api/modules';

type Scan = Schemas['VmsScanView'];
type Stage = Schemas['ScanStage'];
const ICON = { done: CheckCircle2, active: Loader2, failed: XCircle, skipped: MinusCircle, pending: CircleDashed } as const;
const TONE = { done: 'text-[var(--vz-good,#16a34a)]', active: 'text-purple animate-spin', failed: 'text-[var(--vz-critical,#dc2626)]',
               skipped: 'text-foreground-muted', pending: 'text-foreground-muted' } as const;
const OUTCOME: Record<string, 'good' | 'warning' | 'critical' | 'neutral'> = {
    completed: 'good', unreachable: 'warning', no_route: 'warning', refused_out_of_scope: 'critical', failed: 'critical' };

function duration(s: number): string {
    if (s < 90) return `${Math.round(s)} s`;
    if (s < 5400) return `${Math.round(s / 60)} min`;
    return `${(s / 3600).toFixed(1)} h`;
}

function StageRow({ s }: { s: Stage }) {
    const I = ICON[s.state] ?? Circle;
    return (
        <li className="flex items-start gap-3 py-2 min-w-0" data-stage={s.key} data-state={s.state}>
            <I className={`w-4 h-4 mt-0.5 shrink-0 ${TONE[s.state]}`} aria-hidden />
            <div className="min-w-0 flex-1">
                <p className="text-sm font-semibold text-foreground">{s.label} <span className="sr-only">({s.state})</span></p>
                <p className="text-[11px] text-foreground-muted wrap-any">{s.at ? fmt(s.at) : s.state === 'skipped' ? 'not reported by its scanner' : s.state}
                    {s.detail ? ` · ${customerText(s.detail)}` : ''}</p>
            </div>
        </li>
    );
}

export function ScanDetail({ scanId, onClose, onChanged }: { scanId: string; onClose: () => void; onChanged: () => void }) {
    const { orgId, can } = useSession();
    const [confirm, setConfirm] = useState(false);
    const act = useAction();
    const list = useResource(useCallback(() => vmsxApi.scans(orgId), [orgId]));
    const scan: Scan | null = list.data?.items.find((x) => x.id === scanId) ?? null;
    const err = list.error ? 'The scan could not be loaded.' : list.data && !scan ? 'This scan is not visible in the active organization.' : null;
    const { reload } = list;
    const running = scan?.state === 'running' || scan?.state === 'queued';
    useEffect(() => {                        // live while the scan waits or runs (the scanner's own progress)
        if (!running) return;
        const t = setInterval(reload, 5000);
        return () => clearInterval(t);
    }, [running, reload]);
    const load = reload;

    const outcomes = (scan?.progress?.outcomes ?? {}) as Record<string, string>;
    const elapsed = scan?.claimed_at ? ((scan.finished_at ? new Date(scan.finished_at).getTime() : Date.parse(new Date().toISOString())) - new Date(scan.claimed_at).getTime()) / 1000 : null;
    const actions = scan && can('vms:scan') ? (
        <>
            {(scan.state === 'queued' || scan.state === 'running') && !scan.cancel_requested_at &&
                <button className={btn('secondary')} onClick={() => setConfirm(true)} data-testid="scan-cancel">Cancel scan</button>}
            {(scan.state === 'failed' || scan.state === 'cancelled') &&
                <button className={btn('primary')} disabled={act.busy} data-testid="scan-retry"
                    onClick={() => void act.run(() => vmsxApi.retryScan(orgId, scan.id), 'A new scan was requested.').then((r) => { if (r) onChanged(); })}>Retry</button>}
        </>
    ) : null;
    return (
        <DetailOverlay open onClose={onClose} testid="scan-detail" actions={actions}
            title={scan ? <>Scan of {scan.targets.join(', ')}</> : 'Scan'}
            subtitle={scan && <>{scan.id} · {scan.activity === 'vuln_openvas' ? 'Vulnerability assessment' : 'Service discovery'} · requested {fmt(scan.created_at)} · {scan.origin}</>}>
            {act.notice}
            {err && <p className="text-sm text-foreground-muted" role="alert">{err}</p>}
            {scan && (
                <>
                    <div className="flex flex-wrap items-center gap-3" data-testid="scan-state">
                        <StatusPill tone={scan.state === 'completed' ? 'good' : scan.state === 'running' || scan.state === 'queued' ? 'warning' : 'critical'} label={scan.state} />
                        {scan.cancel_requested_at && <Tag>cancel requested by {scan.cancel_requested_by} · {fmt(scan.cancel_requested_at)}</Tag>}
                        {elapsed !== null && <span className="text-xs text-foreground-muted">{scan.finished_at ? 'took' : 'running for'} {duration(elapsed)}</span>}
                        {scan.state === 'running' && <span className="text-xs text-foreground-muted" data-testid="scan-eta">
                            {scan.eta_seconds != null ? `about ${duration(scan.eta_seconds)} left (from the scanner's progress)` : scan.percent != null ? 'Estimating' : 'ETA unavailable'}</span>}
                    </div>
                    {scan.state === 'running' && scan.percent != null && (
                        <div aria-label={`Scanner progress ${scan.percent}%`} role="progressbar" aria-valuenow={scan.percent} aria-valuemin={0} aria-valuemax={100}
                            className="h-2 rounded-full bg-card-muted overflow-hidden"><div className="h-full bg-purple transition-[width]" style={{ width: `${scan.percent}%` }} /></div>
                    )}
                    {scan.error && <p className="text-sm rounded-xl border border-border bg-card-muted p-3 wrap-any" data-testid="scan-error">{scan.error}</p>}
                    <div className="grid gap-5 lg:grid-cols-[repeat(2,minmax(0,1fr))]">
                        <section>
                            <h3 className="text-sm font-bold mb-1">Stages</h3>
                            <ol className="divide-y divide-border" data-testid="scan-stages">{scan.stages?.map((s) => <StageRow key={s.key} s={s} />)}</ol>
                        </section>
                        <section className="space-y-4 min-w-0">
                            <div>
                                <h3 className="text-sm font-bold mb-1">Targets</h3>
                                <ul className="space-y-1" data-testid="scan-targets">{scan.targets.map((t) => (
                                    <li key={t} className="flex flex-wrap items-center gap-2 text-sm"><span className="font-mono wrap-any">{t}</span>
                                        {outcomes[t] ? <StatusPill tone={OUTCOME[outcomes[t]] ?? 'neutral'} label={outcomes[t].replace(/_/g, ' ')} />
                                            : <span className="text-[11px] text-foreground-muted">no outcome reported yet</span>}</li>))}</ul>
                            </div>
                            <div className="text-sm">
                                <h3 className="font-bold mb-1">Results</h3>
                                <p>{String(scan.progress?.observations ?? 0)} observation(s) · {String(scan.outcome?.targets_scanned ?? '—')} target(s) scanned · {String(scan.outcome?.verified ?? 0)} finding(s) verified fixed</p>
                                {scan.state === 'completed' && Number(scan.outcome?.targets_scanned ?? 0) > 0 && Number(scan.progress?.observations ?? 0) === 0 &&
                                    <p className="text-[11px] text-foreground-muted mt-1">The scanner reached the target and reported no vulnerability. That is not proof the asset is secure: only the checks of this scan configuration ran.</p>}
                                {scan.outcome?.detail ? <p className="text-[11px] text-foreground-muted mt-1 wrap-any">{customerText(String(scan.outcome.detail))}</p> : null}
                                <p className="mt-2 flex flex-wrap gap-3 text-xs"><Link className="underline" href="/app/vms/findings">Findings</Link>
                                    {scan.asset_ids?.[0] && <Link className="underline" href={`/app/assets/${scan.asset_ids[0]}`}>Affected asset</Link>}</p>
                            </div>
                        </section>
                    </div>
                </>
            )}
            <ConfirmDialog open={confirm} title="Cancel this scan?" tone="danger" confirmLabel="Cancel scan"
                body="A queued scan is cancelled at once. A running scan is stopped by its worker at the next progress report; the assessment is stopped and deleted, and no results are kept."
                reason={{ label: 'Reason (recorded in the audit log)', required: true }} onCancel={() => setConfirm(false)}
                onConfirm={(reason) => { setConfirm(false); void act.run(() => vmsxApi.cancelScan(orgId, scanId, reason ?? ''), 'Cancellation recorded.').then((r) => { if (r) { load(); onChanged(); } }); }} />
        </DetailOverlay>
    );
}
