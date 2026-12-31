'use client';

import { useState } from 'react';
import Link from 'next/link';
import { Bell } from 'lucide-react';
import { btn } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { useSession } from '@/foundation/session/SessionProvider';
import { fmt } from '@/foundation/ui/pilot';
import { useAction } from '@/foundation/ui/module';
import { ctiApi } from '../../api';
import { ListShell } from '../../_ui/ListShell';

export default function NotificationsPage() {
    const { orgId } = useSession();
    const [version, setVersion] = useState(0);
    const act = useAction();
    return (
        <>
            {act.notice}
            <ListShell<Schemas['CtiNotificationView'], Schemas['CtiNotificationList']> title="Notifications" icon={Bell} testid="cti-notifications" noSearch version={version}
                description="Your in-app inbox. Access is re-checked before an entry is created, and a paused watch sends nothing."
                load={(o, q) => ctiApi.notifications(o, q)} rowKey={(n) => n.id} empty="No notifications yet."
                columns={[
                    { key: 'e', header: 'Entity', render: (n) => <Link href={n.open_link} className="font-semibold text-purple">{n.entity_id}</Link> },
                    { key: 's', header: 'What happened', render: (n) => <span className="text-xs">{n.summary}</span> },
                    { key: 'w', header: 'When', render: (n) => <span className="text-xs">{fmt(n.created_at)}</span> },
                    { key: 'd', header: 'Delivery', render: (n) => <StatusPill tone={n.delivery === 'failed' ? 'critical' : 'good'} label={n.delivery} /> },
                    { key: 'x', header: '', render: (n) => (n.acknowledged ? <span className="text-xs">Acknowledged</span> : (
                        <span className="flex gap-1">
                            <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => ctiApi.updateNotification(orgId, n.id, { acknowledged: true })).then(() => setVersion((v) => v + 1))}>Acknowledge</button>
                            <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => ctiApi.updateNotification(orgId, n.id, { muted: true })).then(() => setVersion((v) => v + 1))}>Mute</button>
                        </span>)) },
                ]} />
        </>
    );
}
