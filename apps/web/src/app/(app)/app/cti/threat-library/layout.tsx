'use client';

import type { ReactNode } from 'react';
import { CtiTabs } from '../_ui/TabsLayout';

const TABS = [
    { href: '/app/cti/threat-library/known-threats', label: 'Known threats' },
    { href: '/app/cti/threat-library/campaigns', label: 'Campaigns' },
    { href: '/app/cti/threat-library/malware', label: 'Malware' },
];

export default function Layout({ children }: { children: ReactNode }) {
    return <CtiTabs tabs={TABS} label="Threat Library sections">{children}</CtiTabs>;
}
