'use client';

// Endpoint vulnerabilities: package findings reported by the NovrVMS Agent on enrolled endpoints. Severity (a property of the
// vulnerability) and remediation priority (what to do first on THIS asset) are shown separately. A finding closes only on
// assessment evidence; accepting risk or calling a false positive needs a recorded justification. Wazuh alerts are separate.
import Link from 'next/link';
import { useCallback, useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import { PageHeader, PriorityBadge, Select, SeverityBadge, btn } from '@/components/features/vms/kit';
import { novrvmsApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { StateTag, initialParam, useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';

const STATUS = [['', 'All statuses'], ['open', 'Open (unconfirmed)'], ['confirmed', 'Confirmed'], ['prioritised', 'Prioritised'],
    ['remediation_recommended', 'Remediation recommended'], ['awaiting_approval', 'Awaiting approval'], ['approved', 'Approved'], ['scheduled', 'Scheduled'],
    ['in_progress', 'In progress'], ['failed', 'Failed'], ['verification_pending', 'Verification pending'], ['remediated', 'Remediated'],
    ['accepted_risk', 'Accepted risk'], ['false_positive', 'False positive'], ['reopened', 'Reopened']] as const;
const SEVERITY = [['', 'Any severity'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']] as const;
const label = (s: string) => s.replace(/_/g, ' ');

function Detail({ id, reload }: { id: string; reload: () => void }) {
    const { orgId, can } = useSession();
    const d = useResource(useCallback(() => novrvmsApi.vulnerability(orgId, id), [orgId, id]));
    const act = useAction();
    const [why, setWhy] = useState('');
    const done = () => { d.reload(); reload(); };
    return (
        <Loaded title="Finding detail" data={d.data} error={d.error} reload={d.reload} testid="finding-detail">
            {(x) => (
                <div className="space-y-3 text-sm">
                    {act.notice}
                    <p><strong>{x.finding.cve_id}</strong> in <strong>{x.finding.package_name}</strong> {x.finding.installed_version} on{' '}
                        <Link className="text-purple hover:underline" href={`/app/assets/${x.finding.asset_id}`}>{x.finding.asset_name}</Link>.{' '}
                        Confidence <strong>{x.finding.confidence}</strong>: {x.finding.match_reason}.</p>
                    {x.finding.priority_factors.length > 0 && <p className="text-xs text-foreground-muted">Priority factors: {x.finding.priority_factors.join(' · ')}</p>}
                    <div className="rounded border border-border p-3">
                        <p className="text-xs font-semibold">Remediation guidance</p>
                        <p>{x.guidance.recommendation}</p>
                        {x.guidance.reference && <p className="text-xs">Advisory: <a className="text-purple hover:underline" href={x.guidance.reference} target="_blank" rel="noreferrer noopener">{x.guidance.reference}</a></p>}
                        <p className="text-xs text-foreground-muted">Verification: {x.guidance.verification}</p>
                        {x.guidance.automated_supported
                            ? <p className="text-xs">An approval-gated automated upgrade is available for this endpoint.</p>
                            : <p className="text-xs">Manual remediation: {x.guidance.manual_path || '—'} <span className="text-foreground-muted">({x.guidance.automated_unavailable_reason})</span></p>}
                    </div>
                    {can('vms:manage') && (
                        <div className="flex flex-wrap items-center gap-2">
                            {x.finding.status === 'open' && <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => novrvmsApi.setStatus(orgId, id, { status: 'confirmed', justification: '' }), 'Confirmed.').then(done)}>Confirm finding</button>}
                            {x.guidance.automated_supported && ['confirmed', 'prioritised', 'remediation_recommended', 'reopened', 'failed'].includes(x.finding.status) &&
                                <button className={btn('primary')} disabled={act.busy} onClick={() => void act.run(() => novrvmsApi.propose(orgId, id, { note: '' }), 'Proposed. It needs an approval before anything runs.').then(done)}>Propose remediation</button>}
                            {['remediated', 'accepted_risk', 'false_positive'].includes(x.finding.status) && <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => novrvmsApi.setStatus(orgId, id, { status: 'reopened', justification: '' }), 'Reopened.').then(done)}>Reopen</button>}
                            <TextInput aria-label="Justification" placeholder="Justification (min. 10 characters)" value={why} onChange={(e) => setWhy(e.target.value)} className="w-72" />
                            <button className={btn('ghost')} disabled={act.busy || why.trim().length < 10} onClick={() => void act.run(() => novrvmsApi.setStatus(orgId, id, { status: 'accepted_risk', justification: why.trim() }), 'Risk accepted and recorded.').then(done)}>Accept risk</button>
                            <button className={btn('ghost')} disabled={act.busy || why.trim().length < 10} onClick={() => void act.run(() => novrvmsApi.setStatus(orgId, id, { status: 'false_positive', justification: why.trim() }), 'Marked false positive.').then(done)}>False positive</button>
                        </div>)}
                    {x.finding.justification && <p className="text-xs">Recorded justification: {x.finding.justification}</p>}
                    <p className="text-xs font-semibold">Remediation actions</p>
                    <DataTable rows={x.actions} rowKey={(a) => a.id} empty="No remediation action yet." columns={[
                        { key: 's', header: 'State', render: (a) => <StateTag state={a.state} /> },
                        { key: 'p', header: 'Preview', render: (a) => <span className="text-xs">{a.preview}</span> },
                        { key: 'w', header: 'Who', render: (a) => <span className="text-xs">{a.requested_label}{a.decided_label && ` → ${a.decided_label}`}</span> },
                    ]} />
                    <p className="text-xs font-semibold">Seen in scans</p>
                    <DataTable rows={x.observations} rowKey={(o) => o.assessment_pk} empty="Not recorded in any scan report (found before reporting existed)." columns={[
                        { key: 't', header: 'Scan', render: (o) => <Link className="text-xs text-purple hover:underline" href={`/app/vms/endpoint/reports/${o.assessment_pk}`}>{fmt(o.collected_at)}</Link> },
                        { key: 'c', header: 'Change', render: (o) => <span className="text-xs">{label(o.change)}</span> },
                        { key: 'v', header: 'Installed', render: (o) => <span className="text-xs">{o.installed_version}</span> },
                        { key: 's', header: 'Severity', render: (o) => <SeverityBadge severity={o.severity} /> },
                        { key: 'st', header: 'Status then', render: (o) => <span className="text-xs">{label(o.status_after)}</span> },
                    ]} />
                    <p className="text-xs font-semibold">History and evidence</p>
                    <DataTable rows={x.events} rowKey={(e) => e.occurred_at + e.kind + e.to_status} empty="No history." columns={[
                        { key: 't', header: 'When', render: (e) => <span className="text-xs">{fmt(e.occurred_at)}</span> },
                        { key: 'k', header: 'Event', render: (e) => <span className="text-xs">{label(e.kind)}{e.to_status && `: ${label(e.from_status)} → ${label(e.to_status)}`}</span> },
                        { key: 'a', header: 'Actor', render: (e) => <span className="text-xs">{e.actor_label}</span> },
                        { key: 'd', header: 'Evidence', render: (e) => <code className="text-[11px] break-all">{JSON.stringify(e.details)}</code> },
                    ]} />
                </div>)}
        </Loaded>
    );
}

export default function EndpointVulnerabilitiesPage() {
    const { orgId } = useSession();
    const [status, setStatus] = useState<(typeof STATUS)[number][0]>('');
    const [severity, setSeverity] = useState<(typeof SEVERITY)[number][0]>('');
    const [open, setOpen] = useState<string | null>(initialParam('finding') || null);
    const [q, setQ] = useState('');
    // asset and assessment filters arrive as links (?asset_id=…, ?assessment_id=…) from the asset page and the scan report
    const [assetId, setAssetId] = useState(initialParam('asset_id'));
    const [assessmentId, setAssessmentId] = useState(initialParam('assessment_id'));
    const list = useResource(useCallback(() => novrvmsApi.vulnerabilities(orgId, {
        status, severity, q: q.trim() || undefined, asset_id: assetId || undefined, assessment_id: assessmentId || undefined,
        active: status === '' && !assessmentId ? 'true' : undefined }), [orgId, status, severity, q, assetId, assessmentId]));
    return (
        <>
            <PageHeader title="Endpoint vulnerabilities" icon={ShieldAlert}
                description="Package vulnerabilities found by the NovrVMS Agent. Severity describes the vulnerability; priority says what to fix first on that asset. Unconfirmed findings (upstream version range only) never raise priority. Install the agent from Onboarding." />
            <div className="flex flex-wrap items-center gap-2">
                <Select label="Status" options={STATUS} value={status} onChange={setStatus} /><Select label="Severity" options={SEVERITY} value={severity} onChange={setSeverity} />
                <TextInput aria-label="Search findings" placeholder="Search CVE, package or asset" value={q} onChange={(e) => setQ(e.target.value)} className="w-64" />
                {assetId && <button className={btn('ghost')} onClick={() => setAssetId('')}>Asset filter ✕</button>}
                {assessmentId && <button className={btn('ghost')} onClick={() => setAssessmentId('')}>Scan filter ✕</button>}
                <Link className={btn('secondary')} href="/app/vms/endpoint/reports">Scan reports</Link>
            </div>
            <Loaded title="Findings" hint={list.data ? `${list.data.total} shown · ${Object.entries(list.data.by_severity).map(([k, v]) => `${v} ${k}`).join(' · ')}` : undefined}
                data={list.data} error={list.error} reload={list.reload} testid="endpoint-findings">
                {(d) => <DataTable rows={d.items} rowKey={(v) => v.id} empty="No endpoint findings. Enroll an endpoint and import vulnerability intelligence to see results." columns={[
                    { key: 'p', header: 'Priority', render: (v) => <PriorityBadge priority={v.priority} /> },
                    { key: 'v', header: 'Vulnerability', render: (v) => <button className="font-semibold text-purple hover:underline text-left" onClick={() => setOpen(open === v.id ? null : v.id)}>{v.cve_id}<span className="block text-[11px] font-normal text-foreground-muted">{v.package_name} {v.installed_version}{v.fixed_version ? ` → fix ${v.fixed_version}` : ' · no fix published'}</span></button> },
                    { key: 's', header: 'Severity', render: (v) => <span className="text-xs"><SeverityBadge severity={v.severity} />{v.cvss != null && ` CVSS ${v.cvss}`}{v.kev && ' · KEV'}</span> },
                    { key: 'a', header: 'Asset', render: (v) => <Link className="text-xs text-purple hover:underline" href={`/app/assets/${v.asset_id}`}>{v.asset_name}</Link> },
                    { key: 'c', header: 'Confidence', render: (v) => <span className="text-xs">{v.confidence}</span> },
                    { key: 'st', header: 'Status', render: (v) => <StateTag state={v.status} /> },
                    { key: 'l', header: 'Last observed', render: (v) => <span className="text-xs">{fmt(v.last_observed_at)}</span> },
                ]} />}
            </Loaded>
            {open && <Detail key={open} id={open} reload={list.reload} />}
        </>
    );
}
