'use client';

// Delivery and subscriptions. Reports are downloaded from their page with a verified checksum; there is no delivery channel in the API yet.
import Link from 'next/link';
import { Send } from 'lucide-react';
import { PageHeader, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle } from '@/components/features/vms/ui';

export default function DeliveryPage() {
    return (
        <>
            <PageHeader title="Delivery and subscriptions" icon={Send} description="How reports reach people." />
            <Card data-testid="delivery-unavailable">
                <SectionTitle title="Download only, today" />
                <div className="mt-3 text-sm space-y-2">
                    <p>A generated report is delivered by downloading it from its page; the API verifies its SHA-256 on every download. No report is sent by email or any other channel, so there is no delivery history or failed delivery to show, and no subscription can be created.</p>
                    <p className="text-xs text-foreground-muted">Backend dependency: delivery channels (email and others), a recipient list restricted to users of the same organization, a delivery record per attempt with its outcome, and subscriptions tied to a schedule. Cross-organization delivery must be refused by the API.</p>
                    <Link className={btn('secondary')} href="/app/reports/library">Open the report library</Link>
                </div>
            </Card>
        </>
    );
}
