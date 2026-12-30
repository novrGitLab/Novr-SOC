'use client';

import { Hash } from 'lucide-react';
import { ctiApi } from '../../api';
import { IndicatorListPage } from '../../_ui/lists';

export default function Page() {
    return <IndicatorListPage title="File hashes" icon={Hash} testid="cti-hashes" empty="No hash indicators yet."
        description="Indicators older than 30 days from their dated observation, or undated, are context only. Shown only for sources that are enabled, permitted and cleared for display." load={(o, q) => ctiApi.hashes(o, q)} />;
}
