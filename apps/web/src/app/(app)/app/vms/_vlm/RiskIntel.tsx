'use client';

// Risk intelligence: the explained priorities of the findings that matter most, and how much intelligence backs them.
import Link from 'next/link';
import { useCallback } from 'react';
import { KpiCard, PriorityBadge, Tag, btn } from '@/components/features/vms/kit';
import { vlmApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { useAction } from '@/foundation/ui/module';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';

export function RiskIntel() {
    const { orgId, can } = useSession();
    const risk = useResource(useCallback(() => vlmApi.risk(orgId), [orgId]));
    const act = useAction();
    return (
        <Loaded title="Explained risk" hint={risk.data ? `Formula ${risk.data.formula_version} · ${risk.data.applied ? 'applied to stored scores' : 'shown beside stored scores'} · ${fmt(risk.data.generated_at)}` : undefined}
            data={risk.data} error={risk.error} reload={risk.reload} testid="vlm-risk-intel"
            action={can('vms:manage') ? <button className={btn('secondary')} disabled={act.busy}
                onClick={() => void act.run(() => vlmApi.refreshRisk(orgId), (r) => `${r.explained} findings explained, ${r.remaining} remaining.`).then(() => risk.reload())}>Explain next batch</button> : undefined}>
            {(d) => (
                <div className="space-y-4">
                    {act.notice}
                    <div className="grid grid-cols-2 xl:grid-cols-5 gap-3">
                        <KpiCard label="Open findings" value={d.open_total} reason="Unavailable" />
                        <KpiCard label="Known exploited (KEV)" value={d.kev_open} tone={d.kev_open ? 'critical' : 'neutral'} reason="Unavailable" />
                        <KpiCard label="High exploit likelihood (EPSS)" value={d.epss_high_open} reason="Unavailable" />
                        <KpiCard label="Internet-facing" value={d.internet_facing_open} reason="Unavailable" />
                        <KpiCard label="CVE findings with intelligence" value={d.cve_findings_with_intel} sub={`of ${d.cve_findings_open}`} reason="Unavailable" />
                    </div>
                    <p className="text-xs text-foreground-muted">Stored priorities: {Object.entries(d.by_stored_priority).map(([k, v]) => `${k} ${v}`).join(' · ') || 'none'} · not yet explained: {d.unexplained}</p>
                    {d.caveats.length > 0 && <ul className="text-xs text-foreground-muted list-disc pl-5">{d.caveats.map((c) => <li key={c}>{c}</li>)}</ul>}
                    <DataTable rows={d.top} rowKey={(r) => r.finding_id} empty="No explained findings yet." columns={[
                        { key: 'p', header: 'Explained / stored', render: (r) => <span className="flex items-center gap-1"><PriorityBadge priority={r.explained_priority} /><span className="text-[11px] text-foreground-muted">was</span><PriorityBadge priority={r.stored_priority} /></span> },
                        { key: 'f', header: 'Finding', render: (r) => <Link className="font-semibold text-purple hover:underline" href={`/app/vms/findings/${r.finding_id}`}>{r.title}<span className="block text-[11px] font-normal text-foreground-muted">{r.host}</span></Link> },
                        { key: 's', header: 'Score', render: (r) => <span className="font-semibold">{r.score}</span> },
                        { key: 'x', header: 'Exploitation', render: (r) => <span className="text-xs">{r.exploitability.replace(/_/g, ' ')}{r.kev ? ' · KEV' : ''}{r.epss != null ? ` · EPSS ${r.epss}` : ''}</span> },
                        { key: 'w', header: 'Why', className: 'hidden lg:table-cell', render: (r) => <span className="flex flex-wrap gap-1">{r.factors.map((f) => <Tag key={f}>{f}</Tag>)}</span> },
                    ]} />
                </div>
            )}
        </Loaded>
    );
}
