'use client';

import type { ReactNode } from 'react';
import { ModuleTabs } from '@/foundation/ui/module';

const TABS = [
    { href: '/app/cti/vulnerabilities/all-cves', label: 'All CVEs' }, { href: '/app/cti/vulnerabilities/known-exploited', label: 'Known exploited' },
    { href: '/app/cti/vulnerabilities/vendors', label: 'Vendors' }, { href: '/app/cti/vulnerabilities/products', label: 'Products' },
];

export default function VulnerabilityLayout({ children }: { children: ReactNode }) {
    return <><ModuleTabs tabs={TABS} label="Vulnerability Intelligence sections" />{children}</>;
}
