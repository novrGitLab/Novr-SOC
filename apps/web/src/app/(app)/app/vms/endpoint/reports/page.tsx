'use client';

// Endpoint scan reports: one row per NovrVMS assessment (a persistent record of what was collected, how it ended and what changed).
// An incomplete or not-assessed scan is never shown as clean: the outcome column says what actually happened.
import Link from 'next/link';
import { useCallback, useState } from 'react';
import { FileText } from 'lucide-react';
import { PageHeader, Select } from '@/components/features/vms/kit';
import { novrvmsApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { StateTag } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';

const OUTCOME = [['', 'Any outcome'], ['completed', 'Completed'], ['completed_with_warnings', 'Completed with warnings'], ['partial', 'Partial'],
    ['failed', 'Failed'], ['interrupted', 'Interrupted']] as const;
const KIND = [['', 'Any kind'], ['full', 'Full'], ['incremental', 'Incremental']] as const;
const label = (s: string) => s.replace(/_/g, ' ');
const duration = (ms: number | null | undefined) => (ms == null ? '—' : ms < 1000 ? `${ms} ms` : `${Math.round(ms / 100) / 10} s`);

export default function EndpointReportsPage() {
    const { orgId } = useSession();
    const [outcome, setOutcome] = useState<(typeof OUTCOME)[number][0]>('');
    const [kind, setKind] = useState<(typeof KIND)[number][0]>('');
    const list = useResource(useCallback(() => novrvmsApi.assessments(orgId, { outcome, kind, limit: 100 }), [orgId, outcome, kind]));
    return (
        <>
            <PageHeader title="Endpoint scan reports" icon={FileText}
                description="Every NovrVMS assessment is kept as a report: what was collected, how the scan ended, coverage, findings and what changed since the previous scan. A scan that did not complete, or could not be matched against advisories, is never shown as clean." />
            <div className="flex flex-wrap gap-2"><Select label="Outcome" options={OUTCOME} value={outcome} onChange={setOutcome} /><Select label="Kind" options={KIND} value={kind} onChange={setKind} /></div>
            <Loaded title="Assessments" hint={list.data ? `${list.data.total} total · ${Object.entries(list.data.by_outcome).map(([k, v]) => `${v} ${label(k)}`).join(' · ')}` : undefined}
                data={list.data} error={list.error} reload={list.reload} testid="endpoint-reports">
                {(d) => <DataTable rows={d.items} rowKey={(a) => a.id} empty="No assessments yet. They appear after an enrolled endpoint reports." columns={[
                    { key: 'w', header: 'Collected', render: (a) => <Link className="text-xs font-semibold text-purple hover:underline" href={`/app/vms/endpoint/reports/${a.id}`}>{fmt(a.collected_at)}</Link> },
                    { key: 'a', header: 'Asset', render: (a) => <Link className="text-xs text-purple hover:underline" href={`/app/assets/${a.asset_id}`}>{a.asset_name || a.asset_id.slice(0, 8)}</Link> },
                    { key: 'k', header: 'Kind', render: (a) => <span className="text-xs">{a.kind}</span> },
                    { key: 'o', header: 'Outcome', render: (a) => <StateTag state={a.outcome ?? a.state} label={label(a.outcome ?? a.state)} /> },
                    { key: 'p', header: 'Packages', render: (a) => <span className="text-xs">{a.package_count}</span> },
                    { key: 'f', header: 'Findings', render: (a) => <span className="text-xs">{a.new_findings} new · {a.resolved_findings} resolved</span> },
                    { key: 'm', header: 'Warnings / errors', render: (a) => <span className="text-xs">{a.warning_count} / {a.error_count}</span> },
                    { key: 'd', header: 'Duration', render: (a) => <span className="text-xs">{duration(a.duration_ms)}</span> },
                ]} />}
            </Loaded>
        </>
    );
}
