'use client';

import { useCallback, useState } from 'react';
import { btn } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { selectCls, useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { ctiApi } from '../api';

/** Recurring generation. Delivery is an in-app link only: nothing is sent by email. */
export function ScheduleStrip({ kind }: { kind: 'brief' | 'report' }) {
    const { orgId, can } = useSession();
    const [version, setVersion] = useState(0);
    const [cadence, setCadence] = useState('weekly');
    const act = useAction();
    const res = useResource(useCallback(() => (version >= 0 ? ctiApi.schedules(orgId) : Promise.reject(new Error('unreachable'))), [orgId, version]));
    const bump = () => setVersion((v) => v + 1);
    return (
        <Loaded title="Schedules" hint="Delivered as a link in the app. Nothing is emailed." data={res.data} error={res.error} reload={res.reload} testid={`cti-schedules-${kind}`}>
            {(d) => (
                <div className="space-y-3">
                    {can('intel:manage') && (
                        <div className="flex items-end gap-2">
                            <select className={selectCls} value={cadence} onChange={(e) => setCadence(e.target.value)} aria-label="Cadence"><option value="daily">Daily</option><option value="weekly">Weekly</option><option value="monthly">Monthly</option></select>
                            <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => ctiApi.createSchedule(orgId, kind, cadence), 'Scheduled.').then(bump)}>Schedule</button>
                        </div>)}
                    {act.notice}
                    <DataTable rows={d.items.filter((s) => s.kind === kind)} rowKey={(s) => s.id} caption="Schedules" empty="No schedule." columns={[
                        { key: 'c', header: 'Cadence', render: (s) => <span className="text-xs">{s.cadence}</span> },
                        { key: 'n', header: 'Next run', render: (s) => <span className="text-xs">{fmt(s.next_run_at)}</span> },
                        { key: 's', header: 'State', render: (s) => <StatusPill tone={s.paused ? 'neutral' : 'good'} label={s.paused ? 'Paused' : 'Active'} /> },
                        { key: 'x', header: '', render: (s) => (can('intel:manage') ? <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => ctiApi.updateSchedule(orgId, s.id, !s.paused)).then(bump)}>{s.paused ? 'Resume' : 'Pause'}</button> : null) },
                    ]} />
                </div>
            )}
        </Loaded>
    );
}
