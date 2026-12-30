'use client';

import { Link } from 'lucide-react';
import { ctiApi } from '../../api';
import { IndicatorListPage } from '../../_ui/lists';

export default function Page() {
    return <IndicatorListPage title="URLs" icon={Link} testid="cti-ioc-urls" empty="No URL indicators yet."
        description="URLs are shown as data and are never fetched or opened by NovrSOC. Shown only for sources that are enabled, permitted and cleared for display." load={(o, q) => ctiApi.iocUrls(o, q)} />;
}
