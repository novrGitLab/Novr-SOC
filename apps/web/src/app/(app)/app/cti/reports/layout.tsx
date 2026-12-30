'use client';

import type { ReactNode } from 'react';
import { CtiTabs } from '../_ui/TabsLayout';

const TABS = [
    { href: '/app/cti/reports/briefs', label: 'Intelligence briefs' },
    { href: '/app/cti/reports/reports', label: 'Reports' },
    { href: '/app/cti/reports/exports', label: 'Exports' },
];

export default function Layout({ children }: { children: ReactNode }) {
    return <CtiTabs tabs={TABS} label="Reports and Exports sections">{children}</CtiTabs>;
}
