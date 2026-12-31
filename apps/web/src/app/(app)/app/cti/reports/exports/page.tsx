'use client';

import { useCallback, useState } from 'react';
import { Download } from 'lucide-react';
import { PageHeader, btn } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { ctiApi } from '../../api';

const TONE = { complete: 'good', failed: 'critical', expired: 'neutral', queued: 'warning', running: 'warning' } as const;
const DATASETS = [['findings', 'Findings'], ['watches', 'My watches'], ['threat_matches', 'Threat matches']] as const;

export default function ExportsPage() {
    const { orgId, can } = useSession();
    const [version, setVersion] = useState(0);
    const act = useAction();
    const res = useResource(useCallback(() => (version >= 0 ? ctiApi.exports(orgId, { limit: 50 }) : Promise.reject(new Error('unreachable'))), [orgId, version]));
    return (
        <>
            <PageHeader title="Exports" icon={Download} description="CSV snapshots of your own data. Cells that could run as a spreadsheet formula are neutralised. Public-source columns appear only when the source's terms allow export. Downloads expire after 7 days." />
            {can('intel:manage') && (
                <div className="flex flex-wrap gap-2">{DATASETS.map(([k, l]) => (
                    <button key={k} className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => ctiApi.createExport(orgId, k), `${l} export requested.`).then(() => setVersion((v) => v + 1))}>Export {l.toLowerCase()}</button>))}
                </div>)}
            {act.notice}
            <Loaded title="Exports" data={res.data} error={res.error} reload={res.reload} testid="cti-exports">
                {(d) => (
                    <DataTable rows={d.items} rowKey={(x) => x.id} caption="Exports" empty="No exports yet." columns={[
                        { key: 'd', header: 'Dataset', render: (x) => <span className="font-semibold">{x.dataset.replace(/_/g, ' ')}</span> },
                        { key: 's', header: 'Status', render: (x) => <span><StatusPill tone={TONE[x.status]} label={x.status} />{x.error && <p className="text-xs">{x.error}</p>}</span> },
                        { key: 'r', header: 'Rows', render: (x) => <span className="text-xs">{x.row_count}</span> },
                        { key: 'c', header: 'Requested', render: (x) => <span className="text-xs">{x.requested_by} · {fmt(x.created_at)}</span> },
                        { key: 'e', header: 'Expires', render: (x) => <span className="text-xs">{fmt(x.expires_at)}</span> },
                        { key: 'x', header: '', render: (x) => (x.downloadable ? <a className={btn('secondary')} href={ctiApi.exportDownloadPath(x.id)}>Download</a> : null) },
                    ]} />
                )}
            </Loaded>
        </>
    );
}
