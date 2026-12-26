'use client';

import type { ReactNode } from 'react';
import { ModuleTabs } from '@/foundation/ui/module';
import { SOAR_TABS } from '../soar/tabs';

export default function WorkspaceLayout({ children }: { children: ReactNode }) {
    return <><ModuleTabs tabs={SOAR_TABS} label="SOAR workspace sections" />{children}</>;
}
