'use client';

import { ShieldCheck } from 'lucide-react';
import { ctiApi } from '../../api';
import { EntityListPage } from '../../_ui/lists';

export default function Page() {
    return <EntityListPage title="Mitigations" icon={ShieldCheck} testid="cti-mitigations" counts={true} empty="No mitigations yet."
        description="ATT&CK mitigations. Shown only for sources that are enabled, permitted and cleared for display." load={(o, q) => ctiApi.mitigations(o, q)} />;
}
