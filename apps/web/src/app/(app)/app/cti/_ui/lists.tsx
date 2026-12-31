'use client';

// Shared list pages for the CTI investigation tabs: entities (actors, threats, techniques) and indicators (IOC and phishing).
import Link from 'next/link';
import type { LucideIcon } from 'lucide-react';
import { StatusPill } from '@/components/features/vms/ui';
import { fmt } from '@/foundation/ui/pilot';
import type { Schemas } from '@/foundation/api/client';
import { SOURCE_NAME } from '../api';
import { ListShell } from './ListShell';

type EntityItem = Schemas['EntityItem'];
type IndicatorItem = Schemas['IndicatorItem'];
type Q = { q?: string; cursor?: string; limit: number };
type EntityResult = Schemas['EntityList'];
type IndicatorResult = Schemas['CtiIndicatorList'];

const STATUS_TONE: Record<string, 'good' | 'warning' | 'neutral'> = { active: 'good', deprecated: 'warning', revoked: 'neutral' };

export function EntityListPage({ title, description, icon, load, testid, counts = false, empty }: {
    title: string; description: string; icon: LucideIcon; load: (orgId: string | null, q: Q) => Promise<EntityResult>; testid: string; counts?: boolean; empty: string;
}) {
    return (
        <ListShell<EntityItem, EntityResult> title={title} icon={icon} description={description} testid={testid} searchLabel={`Search ${title.toLowerCase()}`} load={load}
            rowKey={(e) => e.id} empty={empty}
            columns={[
                { key: 'n', header: 'Name', render: (e) => <Link href={`/app/cti/entity/${e.id}`} className="font-semibold text-purple">{e.name}</Link> },
                { key: 'k', header: 'Type', render: (e) => <span className="text-xs">{e.kind}</span> },
                { key: 'c', header: 'Code', render: (e) => <span className="font-mono text-xs">{e.code || '—'}</span> },
                { key: 'a', header: 'Also known as', render: (e) => <span className="text-xs">{(e.aliases ?? []).slice(0, 4).join(', ') || '—'}</span> },
                ...(counts ? [
                    { key: 't', header: 'Techniques', render: (e: EntityItem) => <span className="text-xs">{e.technique_count ?? '—'}</span> },
                    { key: 'r', header: 'Relationships', render: (e: EntityItem) => <span className="text-xs">{e.related_count ?? '—'}</span> },
                ] : []),
                { key: 'f', header: 'First seen', render: (e) => <span className="text-xs">{e.first_seen ?? 'Unknown'}</span> },
                { key: 'l', header: 'Last seen', render: (e) => <span className="text-xs">{e.last_seen ?? 'Unknown'}</span> },
                { key: 's', header: 'Status', render: (e) => <StatusPill tone={STATUS_TONE[e.status]} label={e.status} /> },
                { key: 'src', header: 'Source', render: (e) => <span className="text-xs">{SOURCE_NAME[e.source] ?? e.source}</span> },
            ]} />
    );
}

export function IndicatorListPage({ title, description, icon, load, testid, empty }: {
    title: string; description: string; icon: LucideIcon; load: (orgId: string | null, q: Q) => Promise<IndicatorResult>; testid: string; empty: string;
}) {
    return (
        <ListShell<IndicatorItem, IndicatorResult> title={title} icon={icon} description={description} testid={testid} searchLabel={`Search ${title.toLowerCase()}`} load={load}
            rowKey={(i) => i.id} empty={empty}
            columns={[
                { key: 'v', header: 'Value', render: (i) => <span className="font-mono text-xs break-all">{i.value}</span> },
                { key: 'c', header: 'Category', render: (i) => <span className="text-xs">{i.categories.join(', ').replace(/_/g, ' ')}</span> },
                { key: 'f', header: 'Freshness', render: (i) => <StatusPill tone={i.freshness === 'current' ? 'good' : 'neutral'}
                    label={i.freshness === 'current' ? 'Current' : i.undated ? 'Context only (undated)' : 'Context only (older than 30 days)'} /> },
                { key: 'o', header: 'Last observed', render: (i) => <span className="text-xs">{i.last_observed ? fmt(i.last_observed) : 'Unknown'}</span> },
                { key: 'a', header: 'Linked to', render: (i) => <span className="text-xs">{(i.actors ?? []).join(', ') || '—'}</span> },
                { key: 's', header: 'Sources', render: (i) => <span className="text-xs">{i.sources.map((s) => SOURCE_NAME[s] ?? s).join(', ')}</span> },
            ]} />
    );
}
