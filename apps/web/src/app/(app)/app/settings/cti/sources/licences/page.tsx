'use client';

import { useCallback } from 'react';
import { Scale } from 'lucide-react';
import { PageHeader } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';
import { ctiApi, SOURCE_NAME } from '@/app/(app)/app/cti/api';

export default function LicencesPage() {
    const { orgId } = useSession();
    const res = useResource(useCallback(() => ctiApi.licences(orgId), [orgId]));
    return (
        <>
            <PageHeader title="Intelligence sources" icon={Scale} description="Administration. Permitted fields, display and export rights, required attribution and review dates. Unknown rights are denied." />
            <Loaded title="Licences" hint={res.data ? `as of ${fmt(res.data.as_of)}` : undefined} data={res.data} error={res.error} reload={res.reload} testid="cti-licences">
                {(d) => (
                    <DataTable rows={d.items} rowKey={(s) => s.key} caption="Licences" columns={[
                        { key: 'n', header: 'Source', render: (s) => <a href={s.url} rel="noreferrer noopener" target="_blank" className="font-semibold text-purple">{SOURCE_NAME[s.key] ?? s.title}</a> },
                        { key: 'r', header: 'Rights', render: (s) => <StatusPill tone={s.rights === 'permitted' ? 'good' : 'critical'} label={s.rights} /> },
                        { key: 'f', header: 'Permitted fields', render: (s) => <span className="text-xs">{s.permitted_fields.join(', ') || '—'}</span> },
                        { key: 'd', header: 'Display / export', render: (s) => <span className="text-xs">{s.display_allowed ? 'display' : 'no display'} · {s.export_allowed ? 'export' : 'no export'}</span> },
                        { key: 'a', header: 'Attribution', render: (s) => <span className="text-xs">{s.attribution || '—'}</span> },
                        { key: 'v', header: 'Agreement', render: (s) => <span className="text-xs">{s.agreement_version || 'none'}</span> },
                        { key: 'rv', header: 'Next review', render: (s) => <span className="text-xs">{s.next_review_at ?? 'not scheduled'}</span> },
                    ]} />
                )}
            </Loaded>
        </>
    );
}
