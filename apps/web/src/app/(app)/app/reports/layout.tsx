'use client';

import type { ReactNode } from 'react';
import { ModuleTabs } from '@/foundation/ui/module';

const TABS = [
    { href: '/app/reports', label: 'Overview', exact: true }, { href: '/app/reports/library', label: 'Library' },
    { href: '/app/reports/generate', label: 'Generate', permission: 'reports:manage' }, { href: '/app/reports/schedules', label: 'Scheduled' },
    { href: '/app/reports/templates', label: 'Templates' }, { href: '/app/reports/delivery', label: 'Delivery and subscriptions' },
];

export default function ReportsLayout({ children }: { children: ReactNode }) {
    return <><ModuleTabs tabs={TABS} label="Reports" />{children}</>;
}
