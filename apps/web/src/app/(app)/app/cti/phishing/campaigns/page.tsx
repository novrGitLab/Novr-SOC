'use client';

import { Target } from 'lucide-react';
import { ctiApi } from '../../api';
import { EntityListPage } from '../../_ui/lists';

export default function Page() {
    return <EntityListPage title="Campaigns" icon={Target} testid="cti-ph-campaigns" counts={true} empty="No campaigns yet."
        description="Campaigns. Shown only for sources that are enabled, permitted and cleared for display." load={(o, q) => ctiApi.phCampaigns(o, q)} />;
}
