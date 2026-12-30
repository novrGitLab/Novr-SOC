'use client';

import { Globe } from 'lucide-react';
import { ctiApi } from '../../api';
import { IndicatorListPage } from '../../_ui/lists';

export default function Page() {
    return <IndicatorListPage title="Domains" icon={Globe} testid="cti-ioc-domains" empty="No domain indicators yet."
        description="Indicators older than 30 days from their dated observation, or undated, are context only. Shown only for sources that are enabled, permitted and cleared for display." load={(o, q) => ctiApi.iocDomains(o, q)} />;
}
