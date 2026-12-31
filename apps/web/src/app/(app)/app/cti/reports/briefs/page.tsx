'use client';

import { useCallback, useState } from 'react';
import Link from 'next/link';
import { FileText } from 'lucide-react';
import { PageHeader, btn } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { selectCls, useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { ctiApi } from '../../api';
import { ScheduleStrip } from '../../_ui/Schedules';

const TONE = { complete: 'good', failed: 'critical', expired: 'neutral', queued: 'warning', running: 'warning' } as const;

export default function Page() {
    const { orgId, can } = useSession();
    const [version, setVersion] = useState(0);
    const [days, setDays] = useState(7);
    const act = useAction();
    const res = useResource(useCallback(() => (version >= 0 ? ctiApi.reports(orgId, 'brief', { limit: 50 }) : Promise.reject(new Error('unreachable'))), [orgId, version]));
    return (
        <>
            <PageHeader title="Intelligence briefs" icon={FileText} description="Short, frozen summaries of what changed and what matters to you: the top known-exploited items, your priority exposures and advisories." />
            {can('intel:manage') && (
                <div className="flex flex-wrap items-end gap-2">
                    <label className="text-xs text-foreground-muted flex flex-col gap-1">Period
                        <select className={selectCls} value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Period"><option value={1}>Last 24 hours</option><option value={7}>Last 7 days</option><option value={30}>Last 30 days</option></select>
                    </label>
                    <button className={btn('primary')} disabled={act.busy} onClick={() => void act.run(() => ctiApi.createReport(orgId, 'brief', days), 'Requested.').then(() => setVersion((v) => v + 1))}>Generate brief</button>
                </div>)}
            {act.notice}
            <Loaded title="Intelligence briefs" hint="Each one is frozen when requested and expires after 7 days." data={res.data} error={res.error} reload={res.reload} testid="cti-reports-brief">
                {(d) => (
                    <DataTable rows={d.items} rowKey={(r) => r.id} caption="Intelligence briefs" empty="None yet." columns={[
                        { key: 't', header: 'Title', render: (r) => r.status === 'complete' ? <Link href={`/app/cti/reports/view/${r.id}`} className="font-semibold text-purple">{r.title}</Link> : <span>{r.title}</span> },
                        { key: 'p', header: 'Interval (UTC)', render: (r) => <span className="text-xs">{fmt(r.period_start)} to {fmt(r.period_end)}</span> },
                        { key: 's', header: 'Status', render: (r) => <span><StatusPill tone={TONE[r.status]} label={r.status} />{r.error && <p className="text-xs">{r.error}</p>}</span> },
                        { key: 'b', header: 'Requested by', render: (r) => <span className="text-xs">{r.scheduled ? 'Schedule' : r.requested_by}</span> },
                        { key: 'e', header: 'Expires', render: (r) => <span className="text-xs">{fmt(r.expires_at)}</span> },
                        { key: 'd', header: '', render: (r) => (r.status === 'complete' ? <a className={btn('secondary')} href={ctiApi.reportDownloadPath(r.id)}>Download</a> : null) },
                    ]} />
                )}
            </Loaded>
            <ScheduleStrip kind="brief" />
        </>
    );
}
