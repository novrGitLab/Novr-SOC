'use client';

import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useCallback } from 'react';
import { Bug } from 'lucide-react';
import { PageHeader } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';
import { ctiApi, SEVERITY_TONE, SOURCE_NAME } from '../../../api';

export default function CveDetailPage() {
    const { cveId } = useParams<{ cveId: string }>();
    const { orgId } = useSession();
    const res = useResource(useCallback(() => ctiApi.cve(orgId, cveId), [orgId, cveId]));
    return (
        <>
            <PageHeader title={cveId} icon={Bug} description={<Link href="/app/cti/vulnerabilities/all-cves" className="text-purple">Back to all CVEs</Link>} />
            <Loaded title="Record" data={res.data} error={res.error} reload={res.reload} testid="cti-cve-detail">
                {(d) => (
                    <div className="space-y-4">
                        <div className="flex flex-wrap items-center gap-2">
                            <StatusPill tone={SEVERITY_TONE[d.severity]} label={d.score === null || d.score === undefined ? d.severity : `${d.severity} ${d.score}`} />
                            {d.kev && <StatusPill tone="critical" label="Known exploited" />}
                            {d.state === 'rejected' && <StatusPill tone="neutral" label="Rejected" />}
                        </div>
                        {d.title && <p className="font-semibold">{d.title}</p>}
                        <p className="text-sm whitespace-pre-wrap">{d.description || 'No description published.'}</p>
                        {d.kev && <p className="text-xs" data-testid="cti-kev-box">Catalogue date {d.kev_added ?? '—'} · External due date {d.kev_due ?? '—'}. {d.kev_due_label} {d.kev_action}</p>}
                        <Card>
                            <SectionTitle title="What each source says" hint="Both statements are kept; neither overwrites the other" />
                            <div className="mt-3">
                                <DataTable rows={d.statements} rowKey={(s) => s.source} empty="No source statement is available to display." columns={[
                                    { key: 's', header: 'Source', render: (s) => <span className="font-semibold">{SOURCE_NAME[s.source] ?? s.source}</span> },
                                    { key: 'c', header: 'CVSS', render: (s) => <span className="text-xs">{s.cvss.map((c) => `v${c.version} ${c.score ?? '—'} ${c.vector}`).join('; ') || 'Unscored'}</span> },
                                    { key: 'w', header: 'Weaknesses', render: (s) => <span className="text-xs">{s.weaknesses.join(', ') || '—'}</span> },
                                    { key: 'm', header: 'Modified', render: (s) => <span className="text-xs">{fmt(s.modified_at)}</span> },
                                    { key: 'r', header: 'References', render: (s) => <ul className="text-xs list-disc ml-4">{s.references.slice(0, 5).map((u) => <li key={u}><a href={u} rel="noreferrer noopener" target="_blank" className="text-purple break-all">{u}</a></li>)}</ul> },
                                ]} />
                            </div>
                        </Card>
                        <Card>
                            <SectionTitle title="Affected products" hint="Matches without a complete version range stay under review" />
                            <div className="mt-3">
                                <DataTable rows={d.affected} rowKey={(a) => `${a.source}|${a.vendor}|${a.product}|${a.version_start}|${a.version_end}|${a.version_exact}|${a.status}`} empty="No affected-product data." columns={[
                                    { key: 'p', header: 'Product', render: (a) => <span className="text-xs">{a.vendor} / {a.product}</span> },
                                    { key: 'v', header: 'Versions', render: (a) => <span className="text-xs">{a.version_exact || [a.version_start, a.version_end].filter(Boolean).join(' to ') || 'Unspecified'}</span> },
                                    { key: 'st', header: 'Status', render: (a) => <span className="text-xs">{a.status}</span> },
                                    { key: 'rv', header: 'Review', render: (a) => (a.review ? <StatusPill tone="warning" label="Under review" /> : <span className="text-xs text-foreground-muted">Complete</span>) },
                                    { key: 'sr', header: 'Source', render: (a) => <span className="text-xs">{SOURCE_NAME[a.source] ?? a.source}</span> },
                                ]} />
                            </div>
                        </Card>
                        {d.attribution.map((n) => <p key={n} className="text-xs text-foreground-muted">{n}</p>)}
                    </div>
                )}
            </Loaded>
        </>
    );
}
