'use client';

// Report templates: what each one covers, whether this installation can generate it, and the module it belongs to.
import Link from 'next/link';
import { FileBarChart } from 'lucide-react';
import { PageHeader, Tag, btn } from '@/components/features/vms/kit';
import { Card } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { reportHref } from '../_ui/catalog';
import { TEMPLATES } from '../_ui/catalog';

export default function TemplatesPage() {
    const { can } = useSession();
    return (
        <>
            <PageHeader title="Report templates" icon={FileBarChart} description="Templates are fixed report types generated from real records. Custom queries and user-defined templates are not offered, because the report API does not support them." />
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3" data-testid="templates">
                {TEMPLATES.map((t) => (
                    <Card key={t.key}>
                        <div className="flex items-center justify-between"><Tag>{t.category}</Tag>{!t.type && <Tag strong>Not available yet</Tag>}</div>
                        <h2 className="font-semibold mt-2">{t.title}</h2><p className="text-xs text-foreground-muted mt-1">{t.summary}</p>
                        {t.dependency && <p className="text-[11px] text-red mt-2">{t.dependency}</p>}
                        <div className="mt-3 flex flex-wrap gap-2">
                            {t.type && can('reports:manage') && <Link className={btn('primary')} href={reportHref(t.type)}>Use this template</Link>}
                            {t.module && <Link className={btn('ghost')} href={t.module.href}>{t.module.label}</Link>}
                        </div>
                    </Card>
                ))}
            </div>
        </>
    );
}
