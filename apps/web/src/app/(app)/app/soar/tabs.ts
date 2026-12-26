// The SOAR workspace: one tab bar shared by every page that belongs to it (SOAR, Playbooks, SLA, Handover).
import type { ModuleTab } from '@/foundation/ui/module';

export const SOAR_TABS: ModuleTab[] = [
    { href: '/app/soar', label: 'Operations centre', exact: true },
    { href: '/app/playbooks', label: 'Playbooks', permission: 'cases:read' },
    { href: '/app/soar/runs', label: 'Activity' },
    { href: '/app/soar/ai', label: 'AI activity' },
    { href: '/app/sla', label: 'SLA', permission: 'cases:read' },
    { href: '/app/soar/rules', label: 'Rules', permission: 'alerts:read' },
    { href: '/app/soar/automation', label: 'Automation' },
    { href: '/app/soar/policy', label: 'Response policy' },
    { href: '/app/soar/approvals', label: 'Approvals' },
    { href: '/app/handover', label: 'Handover', permission: 'handover:write' },
];
