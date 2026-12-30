'use client';

import Link from 'next/link';
import { Network } from 'lucide-react';
import type { Schemas } from '@/foundation/api/client';
import { ctiApi } from '../../api';
import { ListShell } from '../../_ui/ListShell';

type Rel = Schemas['RelationItem'];

export default function Page() {
    return (
        <ListShell<Rel, Schemas['RelationList']> title="Relationships" icon={Network} testid="cti-relationships" searchLabel="Search relationships"
            description="How actors relate to tools, malware, campaigns and techniques, as the source states them. Enabled, permitted and display-cleared sources only."
            load={(o, q) => ctiApi.relationships(o, q)} rowKey={(r) => r.id} empty="No relationships yet."
            columns={[
                { key: 'a', header: 'From', render: (r) => <Link href={`/app/cti/entity/${r.from_id}`} className="font-semibold text-purple">{r.from_name}</Link> },
                { key: 'ak', header: '', render: (r) => <span className="text-xs">{r.from_kind}</span> },
                { key: 'r', header: 'Relationship', render: (r) => <span className="text-xs font-semibold">{r.rel}</span> },
                { key: 'b', header: 'To', render: (r) => <Link href={`/app/cti/entity/${r.to_id}`} className="font-semibold text-purple">{r.to_name}</Link> },
                { key: 'bk', header: '', render: (r) => <span className="text-xs">{r.to_kind}</span> },
                { key: 's', header: 'Source', render: (r) => <span className="text-xs">{r.source}</span> },
            ]} />
    );
}
