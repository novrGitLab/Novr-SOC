'use client';

import { useCallback } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { FileText } from 'lucide-react';
import { PageHeader, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';
import { ctiApi } from '../../../api';

type Row = Record<string, unknown>;

export default function ReportView() {
    const { reportId } = useParams<{ reportId: string }>();
    const { orgId } = useSession();
    const res = useResource(useCallback(() => ctiApi.report(orgId, reportId), [orgId, reportId]));
    return (
        <>
            <PageHeader title={res.data?.title ?? 'Report'} icon={FileText} description={res.data ? `${fmt(res.data.period_start)} to ${fmt(res.data.period_end)} (UTC, end exclusive)` : undefined}
                actions={res.data?.status === 'complete' ? <a className={btn('secondary')} href={ctiApi.reportDownloadPath(reportId)}>Download</a> : undefined} />
            <Loaded title="Contents" hint={res.data ? `frozen ${fmt(String((res.data.body as Row | null)?.frozen_at ?? ''))}` : undefined} data={res.data} error={res.error} reload={res.reload} testid="cti-report">
                {(d) => d.body === null || d.body === undefined ? <p className="text-sm">{d.status === 'expired' ? 'This report has expired. Request a new one.' : d.error || `Status: ${d.status}.`}</p> : (
                    <div className="space-y-4">
                        <div className="flex flex-wrap gap-4 text-sm">{Object.entries(d.counts ?? {}).map(([k, v]) => <span key={k}><strong>{String(v)}</strong> {k.replace(/_/g, ' ')}</span>)}</div>
                        {((d.body as { sections: { key: string; title: string; items: Row[] }[] }).sections).map((s) => (
                            <Card key={s.key}>
                                <SectionTitle title={s.title} hint={`${s.items.length} item(s)`} />
                                <ul className="mt-2 space-y-1 text-xs">{s.items.slice(0, 200).map((it, i) => (
                                    <li key={i}>{typeof it.cve_id === 'string' ? <Link className="font-mono text-purple" href={`/app/cti/vulnerabilities/all-cves/${it.cve_id}`}>{it.cve_id}</Link> : null}
                                        {' '}{String(it.title ?? it.asset_ref ?? '')}{it.priority ? ` · ${String(it.priority)}` : ''}{it.rule ? ` — ${String(it.rule)}` : ''}{it.urgency ? ` · ${String(it.urgency)}` : ''}</li>))}</ul>
                            </Card>))}
                        {(d.credits ?? []).map((c) => <p key={c} className="text-xs text-foreground-muted">{c}</p>)}
                    </div>
                )}
            </Loaded>
        </>
    );
}
