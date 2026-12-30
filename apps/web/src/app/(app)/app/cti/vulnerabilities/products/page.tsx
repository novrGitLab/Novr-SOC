'use client';

import { useSearchParams } from 'next/navigation';
import { Package } from 'lucide-react';
import { StatusPill } from '@/components/features/vms/ui';
import { ctiApi } from '../../api';
import { ListShell } from '../../_ui/ListShell';

type Product = { vendor: string; product: string; cves: number; affected_versions: string[]; excluded_versions: string[]; incomplete_matches: number };

export default function ProductsPage() {
    const vendor = useSearchParams().get('vendor') ?? undefined;
    return (
        <ListShell<Product, Awaited<ReturnType<typeof ctiApi.products>>> title="Products" icon={Package} testid="cti-products" searchLabel="Search products"
            description={vendor ? `Products of ${vendor}.` : 'Products with affected and excluded versions. A match without a complete version range stays under review.'}
            load={(o, q) => ctiApi.products(o, { ...q, vendor })} rowKey={(p) => `${p.vendor}/${p.product}`} empty="No product data yet."
            columns={[
                { key: 'p', header: 'Product', render: (p) => <span className="font-semibold">{p.vendor} / {p.product}</span> },
                { key: 'c', header: 'Distinct CVEs', render: (p) => <span className="tabular-nums">{p.cves}</span> },
                { key: 'a', header: 'Affected versions', render: (p) => <span className="text-xs">{p.affected_versions.join(', ') || '—'}</span> },
                { key: 'x', header: 'Excluded versions', render: (p) => <span className="text-xs">{p.excluded_versions.join(', ') || '—'}</span> },
                { key: 'r', header: 'Review', render: (p) => (p.incomplete_matches ? <StatusPill tone="warning" label={`${p.incomplete_matches} incomplete`} /> : <span className="text-xs text-foreground-muted">None</span>) },
            ]} />
    );
}
