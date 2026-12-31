'use client';

import { useCallback, useState } from 'react';
import { TrendingUp } from 'lucide-react';
import { PageHeader } from '@/components/features/vms/kit';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { selectCls } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { ctiApi } from '../../api';

export default function TrendsPage() {
    const { orgId } = useSession();
    const [days, setDays] = useState(7);
    const res = useResource(useCallback(() => ctiApi.trends(orgId, days), [orgId, days]));
    return (
        <>
            <PageHeader title="Trends" icon={TrendingUp} description="Additions by publication day against the preceding equal period. A day with no completed source check reads Unknown, not zero." />
            <label className="text-xs text-foreground-muted flex flex-col gap-1 w-40">Window
                <select className={selectCls} value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Window">
                    <option value={7}>7 days</option><option value={30}>30 days</option>
                </select>
            </label>
            <Loaded title="Daily additions" hint={res.data ? `${res.data.additions_total} in this period · ${res.data.previous_additions_total} in the previous period` : undefined} data={res.data} error={res.error} reload={res.reload} testid="cti-trends">
                {(d) => (
                    <DataTable rows={d.points.map((p, i) => ({ ...p, prev: d.previous[i] }))} rowKey={(p) => p.day} caption="Trend" columns={[
                        { key: 'd', header: 'Day (UTC)', render: (p) => <span className="text-xs">{p.day}</span> },
                        { key: 'a', header: 'New CVEs', render: (p) => <span className="text-xs">{p.additions ?? 'Unknown'}</span> },
                        { key: 'pa', header: 'Previous period', render: (p) => <span className="text-xs">{p.prev?.additions ?? 'Unknown'}</span> },
                        { key: 'm', header: 'Your matches', render: (p) => <span className="text-xs">{p.matches ?? 'No source connected'}</span> },
                    ]} />
                )}
            </Loaded>
            <p className="text-xs text-foreground-muted">{res.data ? `as of ${fmt(res.data.as_of)}` : ''}</p>
        </>
    );
}
