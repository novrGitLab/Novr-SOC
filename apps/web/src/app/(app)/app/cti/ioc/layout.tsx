'use client';

import type { ReactNode } from 'react';
import { CtiTabs } from '../_ui/TabsLayout';

const TABS = [
    { href: '/app/cti/ioc/ips', label: 'IPs' },
    { href: '/app/cti/ioc/domains', label: 'Domains' },
    { href: '/app/cti/ioc/hashes', label: 'Hashes' },
    { href: '/app/cti/ioc/urls', label: 'URLs' },
    { href: '/app/cti/ioc/lookup', label: 'Lookup' },
];

export default function Layout({ children }: { children: ReactNode }) {
    return <CtiTabs tabs={TABS} label="IOC Intelligence sections">{children}</CtiTabs>;
}
