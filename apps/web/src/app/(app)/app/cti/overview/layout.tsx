'use client';

import type { ReactNode } from 'react';
import { CtiTabs } from '../_ui/TabsLayout';

const TABS = [
    { href: '/app/cti/overview/dashboard', label: 'Dashboard' },
    { href: '/app/cti/overview/trends', label: 'Trends' },
    { href: '/app/cti/overview/latest', label: 'Latest intelligence' },
];

export default function Layout({ children }: { children: ReactNode }) {
    return <CtiTabs tabs={TABS} label="Overview sections">{children}</CtiTabs>;
}
