'use client';

// Scan runs (profile based): the list, and the shared stage list used by the run detail page.
import { capability, customerText } from '@/foundation/ui/names';
import Link from 'next/link';
import type { Schemas } from '@/foundation/api/client';
import { Tag } from '@/components/features/vms/kit';
import { StateTag } from '@/foundation/ui/module';
import { DataTable, fmt } from '@/foundation/ui/pilot';

export type Run = Schemas['ScanRunView'];
export type Stage = Schemas['PlannedStage'];

export const profileLabel = (k: string) => k.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase());

export function StageTable({ stages }: { stages: Stage[] }) {
    return (
        <DataTable rows={stages} rowKey={(s) => s.key} empty="No stages." columns={[
            { key: 'k', header: 'Stage', render: (s) => <span className="font-semibold">{s.key.replace(/_/g, ' ')}</span> },
            { key: 'e', header: 'Capability', render: (s) => <Tag>{capability(s.engine).name}</Tag> },
            { key: 's', header: 'State', render: (s) => <StateTag state={s.state} /> },
            { key: 'd', header: 'Detail', render: (s) => <span className="text-xs text-foreground-muted">{customerText(s.reason || s.detail) || '—'}</span> },
            { key: 't', header: 'Started', className: 'hidden md:table-cell', render: (s) => <span className="text-xs">{fmt(s.started_at)}</span> },
            { key: 'f', header: 'Finished', className: 'hidden md:table-cell', render: (s) => <span className="text-xs">{fmt(s.finished_at)}</span> },
        ]} />
    );
}

export function RunsTable({ runs }: { runs: Run[] }) {
    return (
        <DataTable rows={runs} rowKey={(r) => r.run_id} empty="No scan runs yet. Start one with the guided flow." testid="vlm-runs" columns={[
            { key: 'p', header: 'Profile', render: (r) => <Link className="font-semibold text-purple hover:underline" href={`/app/vms/scans/${r.run_id}`}>{profileLabel(r.profile)}</Link> },
            { key: 's', header: 'State', render: (r) => <StateTag state={r.state} /> },
            { key: 't', header: 'Targets', render: (r) => <span className="text-xs font-mono break-all">{r.targets.slice(0, 3).join(', ')}{r.targets.length > 3 ? ` +${r.targets.length - 3}` : ''}</span> },
            { key: 'h', header: 'Hosts / findings', className: 'hidden md:table-cell', render: (r) => <span className="text-xs">{r.hosts_discovered} / {r.findings_found}{r.authenticated ? ' · authenticated' : ''}</span> },
            { key: 'c', header: 'Started', render: (r) => <span className="text-xs">{fmt(r.created_at)}<span className="block text-foreground-muted">{r.requested_label}</span></span> },
        ]} />
    );
}
