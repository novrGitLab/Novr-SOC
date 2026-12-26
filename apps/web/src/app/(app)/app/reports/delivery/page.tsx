'use client';

// Delivery history for scheduled reports: every attempt, its outcome and error, with a retry for failed ones. Email carries a link to the
// report, never its content; in-app delivery posts a notification. Channels that are not configured are shown as unavailable.
import { useCallback } from 'react';
import { Send } from 'lucide-react';
import { EmptyState, PageHeader, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { useAction, TONE } from '@/foundation/ui/module';
import { fmtDateTime } from '@/foundation/ui/sources';
import { ApiErrorState, LoadingState } from '@/foundation/ui/states';
import { useResource } from '@/foundation/ui/useResource';
import { schedulesApi } from '../api';

export default function DeliveryPage() {
    const { orgId, can } = useSession();
    const list = useResource(useCallback(() => schedulesApi.deliveries(orgId), [orgId]));
    const ch = useResource(useCallback(() => schedulesApi.channels(orgId), [orgId]));
    const act = useAction();
    const manage = can('reports:manage');
    return (
        <>
            <PageHeader title="Delivery and subscriptions" icon={Send} description="Every delivery attempt for scheduled reports in this organization." />
            {act.notice}
            <Card data-testid="delivery-channels">
                <SectionTitle title="Channels" />
                <ul className="mt-3 text-sm space-y-1">
                    {ch.data?.items.map((c) => (
                        <li key={c.channel} className="flex items-center gap-2"><StatusPill tone={c.available ? 'good' : 'warning'} label={c.available ? 'Available' : 'Unavailable'} />
                            <span className="font-medium">{c.channel === 'email' ? 'Email' : 'In-app notification'}</span><span className="text-foreground-muted text-xs">{c.detail}</span></li>
                    ))}
                    {ch.error ? <ApiErrorState error={ch.error} onRetry={ch.reload} /> : null}
                </ul>
            </Card>
            <Card data-testid="delivery-history">
                <SectionTitle title="Delivery history" hint={list.data ? Object.entries(list.data.by_status).map(([k, v]) => `${v} ${k}`).join(' · ') : undefined} />
                {list.error ? <ApiErrorState error={list.error} onRetry={list.reload} /> : !list.data ? <LoadingState label="Loading deliveries" /> : list.data.items.length === 0 ? (
                    <EmptyState title="No deliveries yet" body="A delivery is recorded when a scheduled report is generated for a recipient." />
                ) : (
                    <div className="mt-3 overflow-x-auto"><table className="w-full text-sm">
                        <thead><tr className="text-left text-xs text-foreground-muted"><th className="py-1 pr-3">Recipient</th><th className="pr-3">Channel</th><th className="pr-3">Status</th><th className="pr-3">Attempts</th><th className="pr-3">When</th><th>Detail</th></tr></thead>
                        <tbody>{list.data.items.map((d) => (
                            <tr key={d.id} className="border-t border-border align-top">
                                <td className="py-1.5 pr-3">{d.recipient_label}</td><td className="pr-3">{d.channel}</td>
                                <td className="pr-3"><StatusPill tone={TONE[d.status] ?? 'neutral'} label={d.status} /></td>
                                <td className="pr-3">{d.attempts}</td><td className="pr-3">{fmtDateTime(d.delivered_at ?? d.created_at)}</td>
                                <td className="text-xs">{d.last_error || (d.status === 'pending' ? `Next attempt ${fmtDateTime(d.next_attempt_at)}` : '')}
                                    {manage && d.status === 'failed' && <button className={`${btn('secondary')} ml-2`} disabled={act.busy} onClick={() => void act.run(() => schedulesApi.retry(orgId, d.id), 'Retry queued.').then(() => list.reload())}>Retry</button>}</td>
                            </tr>))}</tbody>
                    </table></div>
                )}
            </Card>
        </>
    );
}
