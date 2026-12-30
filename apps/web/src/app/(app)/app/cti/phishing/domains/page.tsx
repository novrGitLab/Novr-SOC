'use client';

import { Globe } from 'lucide-react';
import { ctiApi } from '../../api';
import { IndicatorListPage } from '../../_ui/lists';

export default function Page() {
    return <IndicatorListPage title="Phishing domains" icon={Globe} testid="cti-ph-domains" empty="No phishing domains yet."
        description="Domains reported for phishing. A suspicious IP address alone never classifies a domain as phishing. Shown only for sources that are enabled, permitted and cleared for display." load={(o, q) => ctiApi.phDomains(o, q)} />;
}
