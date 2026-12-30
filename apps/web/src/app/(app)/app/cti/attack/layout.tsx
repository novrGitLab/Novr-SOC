'use client';

import type { ReactNode } from 'react';
import { CtiTabs } from '../_ui/TabsLayout';

const TABS = [
    { href: '/app/cti/attack/matrix', label: 'Matrix' },
    { href: '/app/cti/attack/techniques', label: 'Techniques' },
    { href: '/app/cti/attack/mitigations', label: 'Mitigations' },
];

export default function Layout({ children }: { children: ReactNode }) {
    return <CtiTabs tabs={TABS} label="MITRE ATT&CK sections">{children}</CtiTabs>;
}
