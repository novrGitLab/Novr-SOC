'use client';

// One asset as the lifecycle sees it: identity, services, scan coverage, findings by priority.
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useCallback } from 'react';
import { Network } from 'lucide-react';
import { PageHeader, PriorityBadge, Tag, btn } from '@/components/features/vms/kit';
import { vlmApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';

export default function AssetLifecyclePage() {
    const { id } = useParams<{ id: string }>();
    const { orgId } = useSession();
    const a = useResource(useCallback(() => vlmApi.asset(orgId, id), [orgId, id]));
    return (
        <>
            <PageHeader title={a.data?.display_name ?? 'Asset'} icon={Network} description="Identity, exposure, services and open findings of this asset."
                actions={<><Link className={btn('ghost')} href="/app/vms/surface">Attack surface</Link><Link className={btn('ghost')} href={`/app/assets/${id}`}>Inventory record</Link></>} />
            <Loaded title="Asset" data={a.data} error={a.error} reload={a.reload} testid="vlm-asset">
                {(d) => (
                    <div className="space-y-4">
                        <dl className="grid grid-cols-2 md:grid-cols-4 gap-3 text-sm">
                            <div><dt className="text-[11px] uppercase text-foreground-muted">Kind</dt><dd>{d.kind}</dd></div>
                            <div><dt className="text-[11px] uppercase text-foreground-muted">Criticality</dt><dd>{d.criticality}</dd></div>
                            <div><dt className="text-[11px] uppercase text-foreground-muted">Exposure</dt><dd>{d.exposure}</dd></div>
                            <div><dt className="text-[11px] uppercase text-foreground-muted">Last scanned</dt><dd>{fmt(d.last_scanned_at)}</dd></div>
                            <div><dt className="text-[11px] uppercase text-foreground-muted">Credentialed scans</dt><dd>{d.credentialed ? 'Yes' : 'No'}</dd></div>
                            <div><dt className="text-[11px] uppercase text-foreground-muted">Enrollment</dt><dd>{d.enrollment || '—'}</dd></div>
                            <div className="col-span-2"><dt className="text-[11px] uppercase text-foreground-muted">Addresses</dt><dd className="font-mono text-xs">{d.addresses.join(', ') || '—'}</dd></div>
                            <div className="col-span-2"><dt className="text-[11px] uppercase text-foreground-muted">Sources</dt><dd className="flex flex-wrap gap-1">{d.sources.map((s) => <Tag key={s}>{s}</Tag>)}</dd></div>
                            <div className="col-span-2"><dt className="text-[11px] uppercase text-foreground-muted">Open findings</dt>
                                <dd className="flex items-center gap-1">{d.open_findings} {(['P1', 'P2', 'P3', 'P4'] as const).map((p) => d.by_priority[p] ? <span key={p} className="flex items-center gap-0.5"><PriorityBadge priority={p} />{d.by_priority[p]}</span> : null)}</dd></div>
                        </dl>
                        <DataTable rows={d.services} rowKey={(s) => `${s.port}/${s.protocol}`} empty="No services recorded for this asset." columns={[
                            { key: 'p', header: 'Port', render: (s) => <span className="font-mono text-xs">{s.port}/{s.protocol}</span> },
                            { key: 'n', header: 'Service', render: (s) => <span className="text-xs">{[s.name, s.product, s.version].filter(Boolean).join(' ') || '—'}</span> },
                            { key: 's', header: 'Source', render: (s) => <span className="text-xs">{s.source}</span> },
                            { key: 'l', header: 'Last seen', render: (s) => <span className="text-xs">{fmt(s.last_seen_at)}</span> },
                        ]} />
                        <p className="text-xs text-foreground-muted">Findings: <Link className="text-purple hover:underline" href={`/app/vms/findings?asset=${id}`}>view this asset&apos;s findings</Link></p>
                    </div>
                )}
            </Loaded>
        </>
    );
}
