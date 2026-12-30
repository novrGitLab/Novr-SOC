'use client';

import Link from 'next/link';
import { Megaphone } from 'lucide-react';
import { StatusPill } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { fmt } from '@/foundation/ui/pilot';
import { ctiApi } from '../../api';
import { ListShell } from '../../_ui/ListShell';

export default function Page() {
    return (
        <>
            <ListShell<Schemas['CtiAdvisoryView'], Schemas['CtiAdvisoryList']> title="Critical advisories" icon={Megaphone} testid="cti-adv-critical" noSearch
                description="Published advisories whose reviewed urgency is critical." load={(o, q) => ctiApi.advCritical(o, q)} rowKey={(a) => a.id} empty="No advisories yet."
                columns={[
                { key: 't', header: 'Advisory', render: (a) => <span><Link href={`/app/cti/vulnerabilities/all-cves/${a.subject_id}`} className="font-mono font-semibold text-purple">{a.subject_id}</Link><br /><span className="text-xs">{a.title}</span></span> },
                { key: 'u', header: 'Urgency', render: (a) => <span><StatusPill tone={a.urgency === 'critical' ? 'critical' : a.urgency === 'high' ? 'warning' : 'neutral'} label={a.urgency} /><p className="text-xs mt-1 max-w-xs">{a.urgency_reason}</p></span> },
                { key: 'i', header: 'Impact', render: (a) => <span className="text-xs">{a.impact}</span> },
                { key: 'a', header: 'Recommended action', render: (a) => <span className="text-xs">{a.action}{a.mitigation ? ` Mitigation: ${a.mitigation}` : ''}</span> },
                { key: 'e', header: 'Evidence', render: (a) => <span className="text-xs">{a.evidence_strength}</span> },
                { key: 'p', header: 'Published', render: (a) => <span className="text-xs">{a.published_at ? fmt(a.published_at) : '—'}{a.status === 'retracted' ? ' (retracted)' : ''}</span> },
            ]} />
        </>
    );
}
