'use client';

import type { ReactNode } from 'react';
import { CtiTabs } from '../_ui/TabsLayout';

const TABS = [
    { href: '/app/cti/advisories/latest', label: 'Latest' },
    { href: '/app/cti/advisories/critical', label: 'Critical' },
    { href: '/app/cti/advisories/my-organisation', label: 'My organisation' },
];

export default function Layout({ children }: { children: ReactNode }) {
    return <CtiTabs tabs={TABS} label="Security Advisories sections">{children}</CtiTabs>;
}
