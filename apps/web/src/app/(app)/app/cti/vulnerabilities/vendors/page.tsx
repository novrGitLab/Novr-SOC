'use client';

import Link from 'next/link';
import { Building } from 'lucide-react';
import { ctiApi } from '../../api';
import { ListShell } from '../../_ui/ListShell';

type Vendor = { vendor: string; products: number; cves: number };

export default function VendorsPage() {
    return (
        <ListShell<Vendor, Awaited<ReturnType<typeof ctiApi.vendors>>> title="Vendors" icon={Building} testid="cti-vendors" searchLabel="Search vendors"
            description="Vendors named in affected-product data, with the number of distinct CVEs. Open a vendor to see its products."
            load={(o, q) => ctiApi.vendors(o, q)} rowKey={(v) => v.vendor} empty="No vendor data yet."
            columns={[
                { key: 'v', header: 'Vendor', render: (v) => <Link href={`/app/cti/vulnerabilities/products?vendor=${encodeURIComponent(v.vendor)}`} className="font-semibold text-purple">{v.vendor}</Link> },
                { key: 'p', header: 'Products', render: (v) => <span className="tabular-nums">{v.products}</span> },
                { key: 'c', header: 'Distinct CVEs', render: (v) => <span className="tabular-nums">{v.cves}</span> },
            ]} />
    );
}
