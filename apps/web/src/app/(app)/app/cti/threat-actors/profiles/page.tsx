'use client';

import { Fingerprint } from 'lucide-react';
import { ctiApi } from '../../api';
import { EntityListPage } from '../../_ui/lists';

export default function Page() {
    return <EntityListPage title="Profiles" icon={Fingerprint} testid="cti-profiles" counts={true} empty="No actor profiles yet."
        description="Actor profiles with technique and relationship counts. Open a name for the full profile. Shown only for sources that are enabled, permitted and cleared for display." load={(o, q) => ctiApi.profiles(o, q)} />;
}
