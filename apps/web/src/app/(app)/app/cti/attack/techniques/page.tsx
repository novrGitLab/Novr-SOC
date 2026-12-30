'use client';

import { Crosshair } from 'lucide-react';
import { ctiApi } from '../../api';
import { EntityListPage } from '../../_ui/lists';

export default function Page() {
    return <EntityListPage title="Techniques" icon={Crosshair} testid="cti-techniques" counts={true} empty="No techniques yet."
        description="ATT&CK techniques and sub-techniques. Revoked and deprecated items are flagged, never deleted. Shown only for sources that are enabled, permitted and cleared for display." load={(o, q) => ctiApi.techniques(o, q)} />;
}
