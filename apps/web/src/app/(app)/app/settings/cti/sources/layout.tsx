'use client';

import type { ReactNode } from 'react';
import { ModuleTabs } from '@/foundation/ui/module';

const TABS = [
    { href: '/app/settings/cti/sources/feed-health', label: 'Feed health' }, { href: '/app/settings/cti/sources/connections', label: 'Connections' },
    { href: '/app/settings/cti/sources/licences', label: 'Licences' },
];

export default function SourcesLayout({ children }: { children: ReactNode }) {
    return <><ModuleTabs tabs={TABS} label="Intelligence source sections" />{children}</>;
}
