'use client';

import { useCallback } from 'react';
import { Plug } from 'lucide-react';
import { PageHeader, btn } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { ctiApi, SOURCE_NAME, SOURCE_TONE } from '@/app/(app)/app/cti/api';

export default function ConnectionsPage() {
    const { orgId, can } = useSession();
    const res = useResource(useCallback(() => ctiApi.connections(orgId), [orgId]));
    const act = useAction();
    const operator = can('platform:monitor');
    return (
        <>
            <PageHeader title="Intelligence sources" icon={Plug} description="Administration. Global sources are controlled by platform operators only. A source whose rights are denied cannot be enabled." />
            {act.notice}
            <Loaded title="Connections" hint={res.data ? `as of ${fmt(res.data.as_of)}` : undefined} data={res.data} error={res.error} reload={res.reload} testid="cti-connections">
                {(d) => (
                    <DataTable rows={d.items} rowKey={(s) => s.key} caption="Connections" columns={[
                        { key: 'n', header: 'Source', render: (s) => <span className="font-semibold">{SOURCE_NAME[s.key] ?? s.title}</span> },
                        { key: 'sc', header: 'Scope', render: () => <span className="text-xs">Global</span> },
                        { key: 's', header: 'State', render: (s) => <StatusPill tone={SOURCE_TONE[s.state]} label={s.enabled ? s.state : s.reason ? 'rights denied' : 'paused'} /> },
                        { key: 'x', header: '', render: (s) => (operator ? (
                            <button className={btn(s.enabled ? 'secondary' : 'primary')} disabled={act.busy || (!s.enabled && !s.can_enable)} title={!s.can_enable ? s.reason : undefined}
                                onClick={() => void act.run(() => ctiApi.setConnection(orgId, s.key, !s.enabled), () => `${SOURCE_NAME[s.key] ?? s.title} ${s.enabled ? 'paused' : 'enabled'}.`).then(() => res.reload())}>
                                {s.enabled ? 'Pause imports' : 'Enable imports'}</button>) : null) },
                    ]} />
                )}
            </Loaded>
        </>
    );
}
