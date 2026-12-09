'use client';

// Brand audit: findings per watch subject by severity and source (RDAP registration, certificate transparency),
// monitoring history and the sources NOT connected. Monitoring results come only from configured sources.
import { useCallback } from 'react';
import { Tag } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import { msspApi } from '@/foundation/api/mssp';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';

export function BrandAudit() {
    const { orgId } = useSession();
    const audit = useResource(useCallback(() => msspApi.brandAudit(orgId), [orgId]));
    return (
        <Loaded title="Brand audit" hint="Per watched brand: findings, sources and monitoring history" data={audit.data} error={audit.error} reload={audit.reload}
            testid="brand-audit">
            {(d) => (
                <>
                    <p className="text-xs mb-2">Monitoring source: <Tag>{d.resolver}</Tag> <span className="text-foreground-muted">generated {fmt(d.generated_at)}</span></p>
                    <div className="max-h-96 overflow-y-auto">
                        <DataTable rows={d.subjects} rowKey={(s) => s.subject_id} empty="No brand is watched yet." columns={[
                            { key: 'v', header: 'Brand', render: (s) => <span className="font-mono break-all">{s.value}</span> },
                            { key: 'f', header: 'Findings', render: (s) => <span>{s.findings_total} <span className="text-foreground-muted">({s.open_findings} open)</span></span> },
                            { key: 'sev', header: 'By severity', render: (s) => <span className="flex flex-wrap gap-1">{Object.entries(s.by_severity).map(([k, n]) => <Tag key={k}>{k} {n}</Tag>)}</span> },
                            { key: 'src', header: 'By source', className: 'hidden md:table-cell', render: (s) => <span className="flex flex-wrap gap-1">{Object.entries(s.by_source).map(([k, n]) => <Tag key={k}>{k} {n}</Tag>)}</span> },
                            { key: 'r', header: 'Last run', render: (s) => s.last_run_at ? <span className="text-xs">{fmt(s.last_run_at)} <StatusPill tone={s.last_outcome === 'completed' ? 'good' : 'warning'} label={s.last_outcome ?? ''} /></span> : <span className="text-xs text-foreground-muted">never</span> },
                        ]} />
                    </div>
                    <ul className="mt-3 list-disc list-inside text-[11px] text-foreground-muted">{d.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul>
                </>
            )}
        </Loaded>
    );
}
