'use client';

import { useState } from 'react';
import Link from 'next/link';
import { Building2 } from 'lucide-react';
import { btn } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { useSession } from '@/foundation/session/SessionProvider';
import { fmt } from '@/foundation/ui/pilot';
import { useAction } from '@/foundation/ui/module';
import { ctiApi } from '../../api';
import { ListShell } from '../../_ui/ListShell';

export default function Page() {
    const { orgId, can } = useSession();
    const [version, setVersion] = useState(0);
    const act = useAction();
    return (
        <>
            {act.notice}
            <ListShell<Schemas['OrgAdvisoryView'], Schemas['OrgAdvisoryList']> title="My organisation" icon={Building2} testid="cti-adv-mine" noSearch version={version}
                description="Published advisories that affect your assets, with your acknowledgement, assignee and verification state. A retraction after you received an advisory is flagged."
                load={(o, q) => ctiApi.advMine(o, q)} rowKey={(a) => a.advisory.id} empty="No published advisory affects your assets."
                columns={[
                    { key: 't', header: 'Advisory', render: (a) => <span><Link href={`/app/cti/vulnerabilities/all-cves/${a.advisory.subject_id}`} className="font-mono font-semibold text-purple">{a.advisory.subject_id}</Link><br /><span className="text-xs">{a.advisory.title}</span>
                        {a.retracted_after_receipt && <StatusPill tone="warning" label="Retracted after you received it" />}</span> },
                    { key: 'u', header: 'Urgency', render: (a) => <span className="text-xs">{a.advisory.urgency}: {a.advisory.urgency_reason}</span> },
                    { key: 'f', header: 'Affected', render: (a) => <span className="text-xs">{a.affected_assets} asset(s), {a.open_findings} open</span> },
                    { key: 'v', header: 'Verification', render: (a) => <span className="text-xs">{a.verification_status.replace(/_/g, ' ')}</span> },
                    { key: 'k', header: 'Acknowledged', render: (a) => <span className="text-xs">{a.acknowledged_at ? `${a.acknowledged_by} · ${fmt(a.acknowledged_at)}` : 'Not yet'}{a.assignee ? ` · ${a.assignee}` : ''}</span> },
                    { key: 'x', header: '', render: (a) => (can('intel:manage') && !a.acknowledged_at && a.advisory.status === 'published' ? (
                        <button className={btn('primary')} disabled={act.busy} onClick={() => void act.run(() => ctiApi.advAck(orgId, a.advisory.id, ''), 'Acknowledged.').then(() => setVersion((v) => v + 1))}>Acknowledge</button>) : null) },
                ]} />
        </>
    );
}
