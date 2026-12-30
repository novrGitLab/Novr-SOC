'use client';

import { Biohazard } from 'lucide-react';
import { ctiApi } from '../../api';
import { EntityListPage } from '../../_ui/lists';

export default function Page() {
    return <EntityListPage title="Known threats" icon={Biohazard} testid="cti-known" counts={true} empty="No known threats yet."
        description="Malware, tools and campaigns. A dual-use tool stays classified as a tool. Shown only for sources that are enabled, permitted and cleared for display." load={(o, q) => ctiApi.known(o, q)} />;
}
