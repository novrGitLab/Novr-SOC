'use client';

import { StatusPill } from '@/components/features/vms/ui';

const TONE: Record<string, 'critical' | 'warning' | 'neutral' | 'good'> = { P1: 'critical', P2: 'critical', P3: 'warning', review: 'neutral' };

/** A priority badge always carries the rule that fired, visible text and not only a tooltip. */
export function PriorityWithRule({ priority, rule }: { priority: string; rule: string }) {
    return <div><StatusPill tone={TONE[priority]} label={priority === 'review' ? 'Review' : priority} /><p className="mt-1 max-w-xs text-xs text-foreground-muted">{rule}</p></div>;
}
