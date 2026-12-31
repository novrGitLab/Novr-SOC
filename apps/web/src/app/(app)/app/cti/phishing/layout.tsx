'use client';

import type { ReactNode } from 'react';
import { CtiTabs } from '../_ui/TabsLayout';

const TABS = [
    { href: '/app/cti/phishing/domains', label: 'Domains' },
    { href: '/app/cti/phishing/urls', label: 'URLs' },
    { href: '/app/cti/phishing/campaigns', label: 'Campaigns' },
];

export default function Layout({ children }: { children: ReactNode }) {
    return <CtiTabs tabs={TABS} label="Phishing Intelligence sections">{children}</CtiTabs>;
}
