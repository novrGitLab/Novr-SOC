'use client';

import type { ReactNode } from 'react';
import { CtiTabs } from '../_ui/TabsLayout';

const TABS = [
    { href: '/app/cti/exposure/asset-matches', label: 'Asset matches' },
    { href: '/app/cti/exposure/threat-matches', label: 'Threat matches' },
    { href: '/app/cti/exposure/remediation', label: 'Remediation' },
];

export default function Layout({ children }: { children: ReactNode }) {
    return <CtiTabs tabs={TABS} label="Threat Exposure sections">{children}</CtiTabs>;
}
