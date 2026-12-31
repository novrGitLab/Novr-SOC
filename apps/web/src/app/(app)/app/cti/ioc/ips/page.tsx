'use client';

import { Network } from 'lucide-react';
import { ctiApi } from '../../api';
import { IndicatorListPage } from '../../_ui/lists';

export default function Page() {
    return <IndicatorListPage title="IP addresses" icon={Network} testid="cti-ips" empty="No IP indicators yet."
        description="Indicators older than 30 days from their dated observation, or undated, are context only. Shown only for sources that are enabled, permitted and cleared for display." load={(o, q) => ctiApi.ips(o, q)} />;
}
