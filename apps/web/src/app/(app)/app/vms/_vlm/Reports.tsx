'use client';

// The lifecycle report (exposure, ageing, coverage, throughput, governance) and the audit trail. Both are read-only.
import { useCallback, useState } from 'react';
import { ExportCsvButton, Select } from '@/components/features/vms/kit';
import { Card, SectionTitle } from '@/components/features/vms/ui';
import { vlmApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';

const WINDOWS = [['7', 'Last 7 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days'], ['365', 'Last year']] as const;

export function LifecycleReport() {
    const { orgId } = useSession();
    const [w, setW] = useState<(typeof WINDOWS)[number][0]>('30');
    const rep = useResource(useCallback(() => vlmApi.report(orgId, Number(w)), [orgId, w]));
    return (
        <Loaded title="Lifecycle report" hint={rep.data ? `Generated ${fmt(rep.data.generated_at)}` : undefined} data={rep.data} error={rep.error} reload={rep.reload} testid="vlm-report"
            action={<Select label="Window" options={WINDOWS} value={w} onChange={setW} />}>
            {(d) => (
                <div className="space-y-4">
                    {d.caveats.length > 0 && <ul className="text-xs text-foreground-muted list-disc pl-5">{d.caveats.map((c) => <li key={c}>{c}</li>)}</ul>}
                    {d.sections.map((s) => {
                        const cols = s.rows[0] ? Object.keys(s.rows[0]) : [];
                        return (
                            <Card key={s.key}>
                                <SectionTitle title={s.title} level={3} action={<ExportCsvButton filename={`vlm-${s.key}.csv`} rows={s.rows} columns={cols.map((c) => ({ key: c, header: c }))} />} />
                                <div className="mt-2"><DataTable rows={s.rows.map((r, i) => ({ r, i }))} rowKey={(x) => String(x.i)} empty="No data in this window." columns={cols.map((c) => ({ key: c, header: c.replace(/_/g, ' '), render: (x: { r: Record<string, string | number | null>; i: number }) => <span className="text-xs">{x.r[c] ?? '—'}</span> }))} /></div>
                            </Card>
                        );
                    })}
                </div>
            )}
        </Loaded>
    );
}

export function AuditTrail() {
    const { orgId } = useSession();
    const a = useResource(useCallback(() => vlmApi.audit(orgId), [orgId]));
    return (
        <Loaded title="Lifecycle audit trail" hint="Scans, scopes, credentials (never their secrets), remediation and risk acceptances" data={a.data} error={a.error} reload={a.reload} testid="vlm-audit">
            {(d) => (
                <DataTable rows={d.items} rowKey={(r) => `${r.at}-${r.action}-${r.resource_id}`} empty="No lifecycle events yet." columns={[
                    { key: 'a', header: 'When', render: (r) => <span className="text-xs">{fmt(r.at)}</span> },
                    { key: 'b', header: 'Action', render: (r) => <span className="font-semibold text-xs">{r.action}</span> },
                    { key: 'c', header: 'Actor', render: (r) => <span className="text-xs">{r.actor}</span> },
                    { key: 'd', header: 'Resource', render: (r) => <span className="text-xs font-mono">{r.resource_type} {r.resource_id}</span> },
                    { key: 'e', header: 'Outcome', render: (r) => <span className="text-xs">{r.outcome}</span> },
                ]} />
            )}
        </Loaded>
    );
}
