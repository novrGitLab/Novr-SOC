'use client';

import Link from 'next/link';
import { Newspaper } from 'lucide-react';
import type { Schemas } from '@/foundation/api/client';
import { fmt } from '@/foundation/ui/pilot';
import { ctiApi, SOURCE_NAME } from '../../api';
import { ListShell } from '../../_ui/ListShell';

export default function LatestPage() {
    return (
        <ListShell<Schemas['ChangeItem'], Schemas['ChangeList']> title="Latest intelligence" icon={Newspaper} testid="cti-latest" noSearch
            description="The published change log: new and revised records, with what changed."
            load={(o, q) => ctiApi.latest(o, q)} rowKey={(c) => String(c.id)} empty="No changes yet."
            columns={[
                { key: 'e', header: 'Record', render: (c) => <Link href={`/app/cti/vulnerabilities/all-cves/${c.entity_id}`} className="font-mono font-semibold text-purple">{c.entity_id}</Link> },
                { key: 'k', header: 'Change', render: (c) => <span className="text-xs">{c.kind}</span> },
                { key: 'f', header: 'Fields', render: (c) => <span className="text-xs">{c.changed_fields.join(', ') || '—'}</span> },
                { key: 's', header: 'Source', render: (c) => <span className="text-xs">{SOURCE_NAME[c.source] ?? c.source}</span> },
                { key: 'a', header: 'When', render: (c) => <span className="text-xs">{fmt(c.at)}</span> },
            ]} />
    );
}
