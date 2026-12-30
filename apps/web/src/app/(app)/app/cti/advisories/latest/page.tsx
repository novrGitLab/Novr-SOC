'use client';

import { useCallback, useState } from 'react';
import Link from 'next/link';
import { Megaphone } from 'lucide-react';
import { btn } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { ctiApi } from '../../api';
import { ListShell } from '../../_ui/ListShell';

function Drafts() {
    const { orgId, can } = useSession();
    const [version, setVersion] = useState(0);
    const act = useAction();
    const res = useResource(useCallback(() => (version >= 0 ? ctiApi.advDrafts(orgId, { limit: 25 }) : Promise.reject(new Error('unreachable'))), [orgId, version]));
    if (!can('intel:manage')) return null;
    return (
        <Loaded title="Drafts for review" hint="Visible to analysts only. Publishing needs a reviewer other than the author." data={res.data} error={res.error} reload={res.reload} testid="cti-drafts">
            {(d) => (<>{act.notice}<DataTable rows={d.items} rowKey={(a) => a.id} caption="Drafts" empty="No drafts." columns={[
                { key: 't', header: 'Draft', render: (a) => <span><span className="font-mono font-semibold">{a.subject_id}</span><br /><span className="text-xs">{a.title}</span></span> },
                { key: 'b', header: 'Drafted by', render: (a) => <span className="text-xs">{a.created_by}</span> },
                { key: 'x', header: '', render: (a) => <button className={btn('primary')} disabled={act.busy} onClick={() => void act.run(() => ctiApi.advPublish(orgId, a.id), 'Published.').then(() => setVersion((v) => v + 1))}>Publish</button> },
            ]} /></>)}
        </Loaded>
    );
}

export default function Page() {
    return (
        <>
            <ListShell<Schemas['CtiAdvisoryView'], Schemas['CtiAdvisoryList']> title="Latest advisories" icon={Megaphone} testid="cti-adv-latest" noSearch
                description="Published, reviewed advisories. A draft is never shown here." load={(o, q) => ctiApi.advLatest(o, q)} rowKey={(a) => a.id} empty="No advisories yet."
                columns={[
                { key: 't', header: 'Advisory', render: (a) => <span><Link href={`/app/cti/vulnerabilities/all-cves/${a.subject_id}`} className="font-mono font-semibold text-purple">{a.subject_id}</Link><br /><span className="text-xs">{a.title}</span></span> },
                { key: 'u', header: 'Urgency', render: (a) => <span><StatusPill tone={a.urgency === 'critical' ? 'critical' : a.urgency === 'high' ? 'warning' : 'neutral'} label={a.urgency} /><p className="text-xs mt-1 max-w-xs">{a.urgency_reason}</p></span> },
                { key: 'i', header: 'Impact', render: (a) => <span className="text-xs">{a.impact}</span> },
                { key: 'a', header: 'Recommended action', render: (a) => <span className="text-xs">{a.action}{a.mitigation ? ` Mitigation: ${a.mitigation}` : ''}</span> },
                { key: 'e', header: 'Evidence', render: (a) => <span className="text-xs">{a.evidence_strength}</span> },
                { key: 'p', header: 'Published', render: (a) => <span className="text-xs">{a.published_at ? fmt(a.published_at) : '—'}{a.status === 'retracted' ? ' (retracted)' : ''}</span> },
            ]} />
            <Drafts />
        </>
    );
}
