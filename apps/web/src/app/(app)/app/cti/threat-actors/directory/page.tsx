'use client';

import { Users } from 'lucide-react';
import { ctiApi } from '../../api';
import { EntityListPage } from '../../_ui/lists';

export default function Page() {
    return <EntityListPage title="Directory" icon={Users} testid="cti-actors" counts={false} empty="No threat actors yet. They appear once a source is enabled and cleared."
        description="Published threat actors and their aliases. A shared alias never merges two groups. Shown only for sources that are enabled, permitted and cleared for display." load={(o, q) => ctiApi.actors(o, q)} />;
}
