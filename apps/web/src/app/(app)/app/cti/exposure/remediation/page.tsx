'use client';

import Link from 'next/link';
import { ListChecks } from 'lucide-react';
import { StatusPill } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { fmt } from '@/foundation/ui/pilot';
import { ctiApi } from '../../api';
import { ListShell } from '../../_ui/ListShell';
import { PriorityWithRule } from '../../_ui/Priority';

export default function RemediationPage() {
    return (
        <ListShell<Schemas['FindingView'], Schemas['FindingList']> title="Remediation" icon={ListChecks} testid="cti-remediation" noSearch
            description="Work in progress: findings that are triaged, assigned, awaiting verification or under an accepted risk. Resolve an item from Asset matches once a comparable recheck is clear."
            load={(o, q) => ctiApi.remediation(o, q)} rowKey={(f) => f.id} empty="Nothing is being worked on."
            columns={[
                { key: 'a', header: 'Asset', render: (f) => <span className="font-semibold">{f.asset_ref}</span> },
                { key: 'c', header: 'CVE', render: (f) => <Link href={`/app/cti/vulnerabilities/all-cves/${f.cve_id}`} className="font-mono text-purple">{f.cve_id}</Link> },
                { key: 'p', header: 'Priority', render: (f) => <PriorityWithRule priority={f.priority} rule={f.priority_rule} /> },
                { key: 's', header: 'Status', render: (f) => <StatusPill tone="neutral" label={f.status.replace(/_/g, ' ')} /> },
                { key: 'o', header: 'Owner', render: (f) => <span className="text-xs">{f.owner_label || 'Unassigned'}</span> },
                { key: 'd', header: 'Due', render: (f) => <span className="text-xs">{f.due_at ? fmt(f.due_at) : '—'}</span> },
                { key: 'x', header: 'Accepted until', render: (f) => <span className="text-xs">{f.accepted_until ? fmt(f.accepted_until) : '—'}</span> },
            ]} />
    );
}
