'use client';

import Link from 'next/link';
import { Bug } from 'lucide-react';
import { StatusPill } from '@/components/features/vms/ui';
import { fmt } from '@/foundation/ui/pilot';
import { ctiApi, SEVERITY_TONE, SOURCE_NAME, type CveItem } from '../../api';
import { ListShell } from '../../_ui/ListShell';

export default function AllCvesPage() {
    return (
        <ListShell<CveItem, Awaited<ReturnType<typeof ctiApi.allCves>>> title="All CVEs" icon={Bug} severities testid="cti-all-cves" searchLabel="Search CVEs"
            description="Public vulnerability records from the CVE Program and the NVD, joined by CVE identifier. A public update alone never creates a finding for your organization."
            load={(o, q) => ctiApi.allCves(o, q)} rowKey={(c) => c.cve_id} empty="No CVE records yet. An operator enables the CVE Program and NVD sources under Intelligence sources."
            columns={[
                { key: 'id', header: 'CVE', render: (c) => <Link href={`/app/cti/vulnerabilities/all-cves/${c.cve_id}`} className="font-mono font-semibold text-purple">{c.cve_id}</Link> },
                { key: 'sev', header: 'Severity', render: (c) => <StatusPill tone={SEVERITY_TONE[c.severity]} label={c.score === null || c.score === undefined ? c.severity : `${c.severity} ${c.score}`} /> },
                { key: 'kev', header: 'Known exploited', render: (c) => (c.kev ? <StatusPill tone="critical" label="Listed" /> : <span className="text-xs text-foreground-muted">Not listed</span>) },
                { key: 't', header: 'Title', render: (c) => <span className="text-xs">{c.title || '—'}</span> },
                { key: 's', header: 'Sources', render: (c) => <span className="text-xs">{c.sources.map((s) => SOURCE_NAME[s] ?? s).join(', ') || '—'}</span> },
                { key: 'm', header: 'Last revised', render: (c) => <span className="text-xs">{fmt(c.modified_at)}</span> },
            ]} />
    );
}
