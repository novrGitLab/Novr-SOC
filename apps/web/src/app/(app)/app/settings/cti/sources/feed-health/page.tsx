'use client';

import { useCallback } from 'react';
import { Activity } from 'lucide-react';
import { PageHeader } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';
import { ctiApi, SOURCE_NAME, SOURCE_TONE } from '@/app/(app)/app/cti/api';

export default function FeedHealthPage() {
    const { orgId } = useSession();
    const res = useResource(useCallback(() => ctiApi.feedHealth(orgId), [orgId]));
    return (
        <>
            <PageHeader title="Intelligence sources" icon={Activity} description="Administration. Last attempt, last success, latest upstream change, next run and the last run's counts. An unchanged source is a healthy check; a source is stale after two missed checks." />
            <Loaded title="Feed health" hint={res.data ? `as of ${fmt(res.data.as_of)}` : undefined} data={res.data} error={res.error} reload={res.reload} testid="cti-feed-health">
                {(d) => (
                    <DataTable rows={d.items} rowKey={(s) => s.key} caption="Feed health" columns={[
                        { key: 'n', header: 'Source', render: (s) => <span className="font-semibold">{SOURCE_NAME[s.key] ?? s.title}</span> },
                        { key: 's', header: 'State', render: (s) => <StatusPill tone={SOURCE_TONE[s.state]} label={s.state} /> },
                        { key: 'a', header: 'Last attempt', render: (s) => <span className="text-xs">{fmt(s.last_attempt_at)}</span> },
                        { key: 'ok', header: 'Last success', render: (s) => <span className="text-xs">{fmt(s.last_success_at)}</span> },
                        { key: 'u', header: 'Upstream change', render: (s) => <span className="text-xs">{fmt(s.last_upstream_change_at)}</span> },
                        { key: 'nx', header: 'Next run', render: (s) => <span className="text-xs">{fmt(s.next_run_at)}</span> },
                        { key: 'c', header: 'Accepted / rejected / updated', render: (s) => <span className="text-xs tabular-nums">{s.accepted} / {s.rejected} / {s.updated}</span> },
                        { key: 'e', header: 'Last error', render: (s) => <span className="text-xs">{s.last_error ? `${s.last_error_code}: ${s.last_error}` : '—'}</span> },
                    ]} />
                )}
            </Loaded>
        </>
    );
}
