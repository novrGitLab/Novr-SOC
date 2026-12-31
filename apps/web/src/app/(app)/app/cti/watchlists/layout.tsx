'use client';

import type { ReactNode } from 'react';
import { CtiTabs } from '../_ui/TabsLayout';

const TABS = [
    { href: '/app/cti/watchlists/monitored-entities', label: 'Monitored entities' },
    { href: '/app/cti/watchlists/notifications', label: 'Notifications' },
];

export default function Layout({ children }: { children: ReactNode }) {
    return <CtiTabs tabs={TABS} label="Watchlists sections">{children}</CtiTabs>;
}
