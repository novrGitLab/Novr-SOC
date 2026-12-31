'use client';

import { useCallback, useState } from 'react';
import Link from 'next/link';
import { LayoutDashboard } from 'lucide-react';
import { PageHeader } from '@/components/features/vms/kit';
import { Card } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { Loaded, fmt } from '@/foundation/ui/pilot';
import { selectCls } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { ctiApi } from '../../api';

export default function DashboardPage() {
    const { orgId } = useSession();
    const [days, setDays] = useState(7);
    const res = useResource(useCallback(() => ctiApi.dashboard(orgId, days), [orgId, days]));
    return (
        <>
            <PageHeader title="Dashboard" icon={LayoutDashboard} description="What changed in public intelligence and what it means for your organization. Every number opens the list behind it." />
            <label className="text-xs text-foreground-muted flex flex-col gap-1 w-40">Window
                <select className={selectCls} value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Window">
                    <option value={1}>Last 24 hours</option><option value={7}>Last 7 days</option><option value={30}>Last 30 days</option>
                </select>
            </label>
            <Loaded title="Summary" hint={res.data ? `since ${fmt(res.data.since)} · as of ${fmt(res.data.as_of)}` : undefined} data={res.data} error={res.error} reload={res.reload} testid="cti-dashboard">
                {(d) => (
                    <>
                        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                            {d.cards.map((c) => (
                                <Card key={c.key}>
                                    <Link href={c.link} className="block" data-testid={`cti-card-${c.key}`}>
                                        <p className="text-xs text-foreground-muted">{c.label}</p>
                                        <p className="text-3xl font-bold">{c.value ?? '—'}</p>
                                        {c.state === 'connect_source' && <p className="text-xs mt-1">Connect an assessment source or import findings to see your exposure. This is not a zero.</p>}
                                    </Link>
                                </Card>))}
                        </div>
                        {(d.notices ?? []).map((n) => <p key={n} className="mt-3 text-xs text-foreground-muted">{n}</p>)}
                        <div className="mt-3 flex flex-wrap gap-2 text-xs">{d.source_health.filter((s) => s.state !== 'gated').map((s) => <span key={s.key}>{s.title}: {s.state}</span>)}</div>
                    </>
                )}
            </Loaded>
        </>
    );
}
