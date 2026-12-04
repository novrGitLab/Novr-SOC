'use client';

// One alert in the shared floating overlay, over the alert list (which keeps its filters and position). The full page
// holds the workflow actions (status, NHAAI investigation, case creation); this view shows the evidence at a glance.
// Log content is untrusted data: it is shown as text, never interpreted.
import Link from 'next/link';
import { useCallback } from 'react';
import { DetailOverlay, SeverityBadge, Tag, btn } from '@/components/features/vms/kit';
import { useSession } from '@/foundation/session/SessionProvider';
import { fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';
import { ALERT_STATUS_LABEL } from '@/foundation/ui/sources';
import { socApi } from './api';

export function AlertPreview({ alertId, onClose }: { alertId: string; onClose: () => void }) {
    const { orgId } = useSession();
    const r = useResource(useCallback(() => socApi.alert(orgId, alertId), [orgId, alertId]));
    const a = r.data;
    const log = a && typeof (a.raw as Record<string, unknown>)?.full_log === 'string' ? String((a.raw as Record<string, unknown>).full_log) : null;
    return (
        <DetailOverlay open onClose={onClose} testid="alert-preview" fullPage={`/app/alerts/${alertId}`}
            title={a ? (a.rule_description || `Rule ${a.rule_id}`) : 'Alert'}
            subtitle={a && <>{a.external_id} · observed {fmt(a.observed_at)} · received {fmt(a.received_at)}</>}
            actions={a?.case_id ? <Link className={btn('secondary')} href={`/app/cases/${a.case_id}`}>Open case</Link> : undefined}>
            {r.error ? <p role="alert" className="text-sm text-foreground-muted">This alert could not be loaded, or it belongs to another organization.</p> : null}
            {a && (
                <>
                    <p className="flex flex-wrap items-center gap-2"><SeverityBadge severity={a.severity} /><Tag>{ALERT_STATUS_LABEL[a.status] ?? a.status}</Tag>
                        <Tag>rule {a.rule_id} · level {a.rule_level}</Tag>{a.mitre_techniques.map((m) => <Tag key={m}>{m}</Tag>)}</p>
                    <dl className="grid grid-cols-[minmax(6rem,10rem)_minmax(0,1fr)] gap-y-2 text-sm [&>dd]:wrap-any">
                        <dt className="text-foreground-muted">Endpoint</dt><dd>{a.agent_name || '—'} <span className="text-foreground-muted">#{a.agent_id}</span>
                            {a.asset_id && <Link className="ml-2 underline text-xs" href={`/app/assets/${a.asset_id}`}>Canonical asset</Link>}</dd>
                        <dt className="text-foreground-muted">Agent groups</dt><dd>{a.agent_groups.join(', ') || '—'}</dd>
                        <dt className="text-foreground-muted">Source address</dt><dd className="font-mono">{a.src_ip ?? '—'}</dd>
                        <dt className="text-foreground-muted">Assignee</dt><dd>{a.assignee_label ?? 'Unassigned'}</dd>
                        <dt className="text-foreground-muted">Case</dt><dd>{a.case_id ? 'linked' : 'none (create one from the full page)'}</dd>
                        {a.status_reason && <><dt className="text-foreground-muted">Status note</dt><dd>{a.status_reason}</dd></>}
                    </dl>
                    {log && <section><h3 className="text-sm font-bold mb-1">Original log line</h3>
                        <pre className="text-[11px] font-mono whitespace-pre-wrap break-all rounded-xl border border-border bg-card-muted p-3 max-h-64 overflow-auto">{log}</pre></section>}
                    <p className="text-[11px] text-foreground-muted">NHAAI investigation, case creation and status changes are on the full page.</p>
                </>
            )}
        </DetailOverlay>
    );
}
