'use client';

// Billing and subscription: plans, each organization's subscription and its usage against the plan limits. No payment provider is configured,
// so nothing here collects or claims a payment; the API says so and this page repeats it.
import { useCallback } from 'react';
import { CreditCard } from 'lucide-react';
import { PageHeader, nf } from '@/components/features/vms/kit';
import { CoverageBar } from '@/components/features/vms/analytics';
import { StatusPill } from '@/components/features/vms/ui';
import { adminxApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';

export default function BillingPage() {
    const { orgId } = useSession();
    const b = useResource(useCallback(() => adminxApi.billing(orgId), [orgId]));
    return (
        <>
            <PageHeader title="Billing and subscription" icon={CreditCard} description="Plans and per-organization usage against plan limits." />
            <Loaded title="Subscriptions and usage" hint={b.data?.note} data={b.data} error={b.error} reload={b.reload} testid="billing">
                {(d) => (
                    <div className="space-y-4">
                        <p className="text-xs"><StatusPill tone="neutral" label={`Payment provider: ${d.payment_provider.replace(/_/g, ' ')}`} /> No payment is collected through NovrSOC.</p>
                        <DataTable rows={d.organizations} rowKey={(o) => o.org_id} empty="No organizations." columns={[
                            { key: 'o', header: 'Organization', render: (o) => <span className="font-semibold">{o.org_name}</span> },
                            { key: 'p', header: 'Plan', render: (o) => <span className="text-xs">{o.plan_name ?? 'No plan'}{o.status && <span className="block text-foreground-muted">{o.status}{o.renews_at ? ` · renews ${fmt(o.renews_at)}` : ''}</span>}</span> },
                            { key: 'a', header: 'Assets', render: (o) => o.max_assets ? <CoverageBar label="" covered={o.assets} total={o.max_assets} /> : <span className="text-xs">{nf.format(o.assets)} (no limit)</span> },
                            { key: 'u', header: 'Users', render: (o) => o.max_users ? <CoverageBar label="" covered={o.users} total={o.max_users} /> : <span className="text-xs">{nf.format(o.users)} (no limit)</span> },
                            { key: 'x', header: 'Over limit', render: (o) => o.over_limit.length ? <StatusPill tone="serious" label={o.over_limit.join(', ')} /> : <span className="text-xs text-foreground-muted">Within limits</span> },
                        ]} />
                        <DataTable rows={d.plans} rowKey={(p) => p.id} empty="No plans defined." columns={[
                            { key: 'n', header: 'Plan', render: (p) => <span className="font-semibold">{p.name}<span className="block text-[11px] font-normal text-foreground-muted">{p.code}</span></span> },
                            { key: 'pr', header: 'Price', render: (p) => <span className="text-xs">{(p.price_minor / 100).toLocaleString('en-GB')} {p.currency} / {p.billing_interval}</span> },
                            { key: 'l', header: 'Limits', render: (p) => <span className="text-xs">{p.max_assets ?? 'unlimited'} assets · {p.max_users ?? 'unlimited'} users</span> },
                            { key: 's', header: 'State', render: (p) => <StatusPill tone={p.active ? 'good' : 'neutral'} label={p.active ? 'active' : 'inactive'} /> },
                        ]} />
                    </div>
                )}
            </Loaded>
        </>
    );
}
