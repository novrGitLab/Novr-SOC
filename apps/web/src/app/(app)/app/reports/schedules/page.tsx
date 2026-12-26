'use client';

// Scheduled reports. The report API generates on request only; there is no schedule store, so this page says what exists today
// and shows the real reports requested by people, never a made-up schedule.
import Link from 'next/link';
import { CalendarClock } from 'lucide-react';
import { PageHeader, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle } from '@/components/features/vms/ui';

export default function SchedulesPage() {
    return (
        <>
            <PageHeader title="Scheduled reports" icon={CalendarClock} description="Recurring report generation." />
            <Card data-testid="schedules-unavailable">
                <SectionTitle title="Not available yet" />
                <div className="mt-3 text-sm space-y-2">
                    <p>Reports are generated on request. The platform has no report schedule store or scheduler, so no recurring report exists and none is shown.</p>
                    <p className="text-xs text-foreground-muted">Backend dependency: a schedule resource (template, organization, recurrence, recipients) and a job that requests the report on time through the existing report API, with per-organization permission checks.</p>
                    <Link className={btn('secondary')} href="/app/reports/library">Open the report library</Link>
                </div>
            </Card>
        </>
    );
}
