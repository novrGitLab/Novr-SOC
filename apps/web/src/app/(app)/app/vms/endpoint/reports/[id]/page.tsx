'use client';

// One endpoint scan report: overview, asset and inventory (with changes), coverage, findings, comparison with the previous scan, errors and warnings.
// Print-friendly (browser print / Save as PDF). JSON and CSV exports are audited server-side and tenant-safe.
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useCallback, useState } from 'react';
import { FileText } from 'lucide-react';
import { PageHeader, SeverityBadge, Tag, btn, downloadText } from '@/components/features/vms/kit';
import { apiErrorFromResponse } from '@/foundation/api/errors';
import { novrvmsApi, novrvmsReportExportPath } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { StateTag, selectCls, useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';

const label = (s: string) => s.replace(/_/g, ' ');
const CONCLUSION: Record<string, string> = {
    vulnerabilities_found: 'Vulnerabilities found', no_vulnerabilities_detected: 'No vulnerabilities detected', not_assessed: 'Not assessed (not a clean result)',
    incomplete: 'Incomplete (not a clean result)', failed: 'Failed', interrupted: 'Interrupted', pending: 'Pending',
};
type Cov = { state?: string; reason?: string; [k: string]: unknown };
const cov = (c: Record<string, unknown>, k: string): Cov => (c[k] && typeof c[k] === 'object' ? (c[k] as Cov) : {});

function Packages({ id }: { id: string }) {
    const { orgId } = useSession();
    const [change, setChange] = useState('');
    const d = useResource(useCallback(() => novrvmsApi.reportPackages(orgId, id, { change: change || undefined, limit: 200 }), [orgId, id, change]));
    return (
        <Loaded title="Inventory" hint={d.data ? `${d.data.total} package(s)` : undefined} data={d.data} error={d.error} reload={d.reload} testid="report-packages"
            action={<select aria-label="Change" className={selectCls} value={change} onChange={(e) => setChange(e.target.value)}>
                {['', 'added', 'changed', 'removed', 'unchanged'].map((c) => <option key={c} value={c}>{c ? label(c) : 'All changes'}</option>)}</select>}>
            {(p) => <DataTable rows={p.items} rowKey={(x) => `${x.ecosystem}/${x.name}/${x.arch}/${x.change}`} empty="No packages." columns={[
                { key: 'n', header: 'Package', render: (x) => <span className="text-xs font-semibold">{x.name}</span> },
                { key: 'v', header: 'Version', render: (x) => <span className="text-xs">{x.previous_version ? `${x.previous_version} → ` : ''}{x.version}</span> },
                { key: 'e', header: 'Ecosystem', render: (x) => <span className="text-xs">{x.ecosystem}{x.arch && ` · ${x.arch}`}</span> },
                { key: 'c', header: 'Change', render: (x) => <Tag>{x.change}</Tag> },
            ]} />}
        </Loaded>
    );
}

export default function EndpointReportPage() {
    const { id } = useParams<{ id: string }>();
    const { orgId } = useSession();
    const act = useAction();
    const d = useResource(useCallback(() => novrvmsApi.report(orgId, id), [orgId, id]));
    async function exportAs(format: 'json' | 'csv', section: 'findings' | 'inventory') {
        await act.run(async () => {
            const r = await fetch(novrvmsReportExportPath(id, format, section), { headers: orgId ? { 'X-Org-Id': orgId } : {}, credentials: 'same-origin', cache: 'no-store' });
            if (!r.ok) throw await apiErrorFromResponse(r);
            downloadText(`novrvms-${format === 'json' ? 'report' : section}-${id.slice(0, 8)}.${format}`, await r.text(), format === 'json' ? 'application/json' : 'text/csv;charset=utf-8');
        }, 'Downloaded (audited).');
    }
    return (
        <>
            <PageHeader title="Endpoint scan report" icon={FileText}
                description={<Link className="text-purple hover:underline" href="/app/vms/endpoint/reports">← All scan reports</Link>}
                actions={<div className="flex flex-wrap gap-2 print:hidden">
                    <button className={btn('secondary')} onClick={() => window.print()}>Print / save as PDF</button>
                    <button className={btn('secondary')} disabled={act.busy} onClick={() => void exportAs('json', 'findings')}>JSON</button>
                    <button className={btn('secondary')} disabled={act.busy} onClick={() => void exportAs('csv', 'findings')}>Findings CSV</button>
                    <button className={btn('secondary')} disabled={act.busy} onClick={() => void exportAs('csv', 'inventory')}>Inventory CSV</button></div>} />
            {act.notice}
            <Loaded title="Overview" data={d.data} error={d.error} reload={d.reload} testid="report-overview">
                {(r) => {
                    const inv = cov(r.coverage, 'inventory'); const match = cov(r.coverage, 'vulnerability_matching');
                    const limitations = Array.isArray(r.coverage.limitations) ? (r.coverage.limitations as string[]) : [];
                    return (
                        <div className="space-y-4 text-sm">
                            <p><strong>{CONCLUSION[r.conclusion] ?? label(r.conclusion)}.</strong> {r.conclusion_detail}</p>
                            <div className="grid sm:grid-cols-2 gap-x-6 gap-y-1 text-xs">
                                <p>Asset: <Link className="text-purple hover:underline" href={`/app/assets/${r.asset.id}`}>{r.asset.name}</Link>{r.asset.hostname && ` (${r.asset.hostname})`}</p>
                                <p>Outcome: <StateTag state={r.assessment.outcome ?? r.assessment.state} label={label(r.assessment.outcome ?? r.assessment.state)} /></p>
                                <p>Kind: {r.assessment.kind} · agent {r.assessment.agent_version}</p>
                                <p>Started: {fmt(r.assessment.started_at)} · collected: {fmt(r.assessment.collected_at)} · processed: {fmt(r.assessment.processed_at)}</p>
                                <p>Duration: {r.assessment.duration_ms == null ? '—' : `${Math.round(r.assessment.duration_ms / 100) / 10} s`}</p>
                                <p>Operating system: {String(r.asset.os?.family ?? '—')} {String(r.asset.os?.version ?? '')}</p>
                                <p>Severity: {Object.entries(r.severity_counts).map(([k, v]) => `${v} ${k}`).join(' · ') || 'none'}</p>
                                <p>Findings in this scan: {r.findings_total}</p>
                            </div>
                            {(r.errors.length > 0 || r.warnings.length > 0) && (
                                <div className="rounded border border-border p-3 text-xs space-y-1" data-testid="report-messages">
                                    {r.errors.map((m) => <p key={m.code + m.message}><Tag strong>error</Tag> {m.message}</p>)}
                                    {r.warnings.map((m) => <p key={m.code + m.message}><Tag>warning</Tag> {m.message}</p>)}
                                </div>)}
                            <div className="rounded border border-border p-3 text-xs space-y-1" data-testid="report-coverage">
                                <p className="font-semibold">Coverage</p>
                                <p>Inventory: <strong>{label(String(inv.state ?? 'unknown'))}</strong> · Vulnerability matching: <strong>{label(String(match.state ?? 'unknown'))}</strong></p>
                                {limitations.map((l) => <p key={l} className="text-foreground-muted">{l}</p>)}
                            </div>
                            <div className="rounded border border-border p-3 text-xs" data-testid="report-comparison">
                                <p className="font-semibold">Compared with the previous scan</p>
                                {r.comparison.available
                                    ? <p>{r.comparison.new} new · {r.comparison.continuing} continuing · {r.comparison.resolved} resolved · {r.comparison.reopened} reopened · {r.comparison.severity_changed} severity change(s) · packages +{r.comparison.packages_added} / ~{r.comparison.packages_changed} / −{r.comparison.packages_removed}</p>
                                    : <p className="text-foreground-muted">{r.comparison.reason_unavailable}</p>}
                            </div>
                            <p className="text-xs font-semibold">Findings</p>
                            <DataTable rows={r.findings} rowKey={(f) => f.finding_id} empty="No findings in this scan." columns={[
                                { key: 'c', header: 'Vulnerability', render: (f) => <span className="text-xs font-semibold">{f.cve_id}<span className="block text-[11px] font-normal text-foreground-muted">{f.title || f.description}</span></span> },
                                { key: 's', header: 'Severity', render: (f) => <span className="text-xs"><SeverityBadge severity={f.severity} />{f.cvss != null && ` CVSS ${f.cvss}`}{f.previous_severity && f.previous_severity !== f.severity && ` (was ${f.previous_severity})`}</span> },
                                { key: 'p', header: 'Package', render: (f) => <span className="text-xs">{f.package_name} {f.installed_version}{f.fixed_version ? ` → fix ${f.fixed_version}` : ' · no fix published'}</span> },
                                { key: 'ch', header: 'Change', render: (f) => <Tag>{f.change}</Tag> },
                                { key: 'st', header: 'Status', render: (f) => <StateTag state={f.status} /> },
                                { key: 'm', header: 'Why / evidence', render: (f) => <span className="text-[11px]">{f.match_rationale} <span className="text-foreground-muted">({f.match_confidence}{f.sources.length > 0 && `; ${f.sources.join(', ')}`})</span>{f.evidence && <code className="block break-all">{f.evidence}</code>}</span> },
                                { key: 'f', header: 'First / last seen', render: (f) => <span className="text-[11px]">{fmt(f.first_detected_at)}<br />{fmt(f.last_observed_at)}</span> },
                                { key: 'd', header: '', render: (f) => <Link className="text-xs text-purple hover:underline print:hidden" href={`/app/vms/endpoint?finding=${f.finding_id}`}>Open</Link> },
                            ]} />
                            {r.findings_total > r.findings.length && <p className="text-xs text-foreground-muted">Showing {r.findings.length} of {r.findings_total}. The JSON export contains all of them.</p>}
                            {r.resolved.length > 0 && <>
                                <p className="text-xs font-semibold">Resolved since the previous scan</p>
                                <DataTable rows={r.resolved} rowKey={(f) => f.finding_id} empty="" columns={[
                                    { key: 'c', header: 'Vulnerability', render: (f) => <span className="text-xs font-semibold">{f.cve_id}</span> },
                                    { key: 'p', header: 'Package', render: (f) => <span className="text-xs">{f.package_name} (was {f.previous_version || f.installed_version})</span> },
                                ]} /></>}
                            <p className="text-xs text-foreground-muted">Remediation: {String(cov(r.coverage, 'remediation').reason ?? '')}</p>
                        </div>);
                }}
            </Loaded>
            <Packages id={id} />
        </>
    );
}
