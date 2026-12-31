'use client';

import { useCallback } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { Fingerprint } from 'lucide-react';
import { PageHeader } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';
import { ctiApi } from '../../api';

export default function EntityPage() {
    const { entityId } = useParams<{ entityId: string }>();
    const { orgId } = useSession();
    const res = useResource(useCallback(() => ctiApi.entity(orgId, entityId), [orgId, entityId]));
    return (
        <>
            <PageHeader title={res.data?.entity.name ?? 'Entity'} icon={Fingerprint} description={res.data ? `${res.data.entity.kind}${res.data.entity.code ? ` · ${res.data.entity.code}` : ''}` : undefined} />
            <Loaded title="Profile" hint={res.data ? `as of ${fmt(res.data.as_of)}` : undefined} data={res.data} error={res.error} reload={res.reload} testid="cti-entity">
                {(d) => (
                    <div className="space-y-4">
                        <div className="flex flex-wrap gap-2"><StatusPill tone={d.entity.status === 'active' ? 'good' : 'warning'} label={d.entity.status} />
                            <span className="text-xs">First seen {d.entity.first_seen ?? 'Unknown'} · last seen {d.entity.last_seen ?? 'Unknown'}</span></div>
                        {(d.entity.aliases ?? []).length > 0 && <p className="text-sm">Also known as: {(d.entity.aliases ?? []).join(', ')}</p>}
                        {(d.pending_alias_review ?? []).length > 0 && <p className="text-xs" role="status">Shares the name {(d.pending_alias_review ?? []).join(', ')} with another group. They are kept separate until an analyst reviews them.</p>}
                        <p className="text-sm whitespace-pre-line">{d.description || 'No description.'}</p>
                        <p className="text-xs">{d.indicators} linked indicator(s).</p>
                        <Card>
                            <SectionTitle title="Relationships" />
                            <div className="mt-3"><DataTable rows={d.relationships} rowKey={(r) => r.id} caption="Relationships" empty="No relationships." columns={[
                                { key: 'a', header: 'From', render: (r) => <Link href={`/app/cti/entity/${r.from_id}`} className="text-purple">{r.from_name}</Link> },
                                { key: 'r', header: 'Relationship', render: (r) => <span className="text-xs">{r.rel}</span> },
                                { key: 'b', header: 'To', render: (r) => <Link href={`/app/cti/entity/${r.to_id}`} className="text-purple">{r.to_name}</Link> },
                            ]} /></div>
                        </Card>
                        {(d.attribution ?? []).map((a) => <p key={a} className="text-xs text-foreground-muted">{a}</p>)}
                    </div>
                )}
            </Loaded>
        </>
    );
}
