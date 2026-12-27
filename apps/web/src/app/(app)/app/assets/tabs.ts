// The Asset inventory module's internal tabs (shared by its own pages and the Endpoint Intelligence endpoints and Sites pages).
import type { ModuleTab } from '@/foundation/ui/module';

export const ASSET_TABS: ModuleTab[] = [
    { href: '/app/assets', label: 'Inventory' },
    { href: '/app/sites', label: 'Sites', permission: 'sites:read' },
];
