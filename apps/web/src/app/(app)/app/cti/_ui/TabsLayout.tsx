'use client';

import type { ReactNode } from 'react';
import { ModuleTabs } from '@/foundation/ui/module';

/** One CTI page's tab strip. Every page of the Cyber Threat Intelligence section uses it so tabs behave identically. */
export function CtiTabs({ tabs, label, children }: { tabs: { href: string; label: string }[]; label: string; children: ReactNode }) {
    return <><ModuleTabs tabs={tabs} label={label} />{children}</>;
}
