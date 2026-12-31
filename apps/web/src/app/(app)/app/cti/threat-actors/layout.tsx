'use client';

import type { ReactNode } from 'react';
import { CtiTabs } from '../_ui/TabsLayout';

const TABS = [
    { href: '/app/cti/threat-actors/directory', label: 'Directory' },
    { href: '/app/cti/threat-actors/profiles', label: 'Profiles' },
    { href: '/app/cti/threat-actors/relationships', label: 'Relationships' },
];

export default function Layout({ children }: { children: ReactNode }) {
    return <CtiTabs tabs={TABS} label="Threat Actors sections">{children}</CtiTabs>;
}
