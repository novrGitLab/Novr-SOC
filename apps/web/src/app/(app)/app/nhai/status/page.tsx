'use client';

// NHAAI / NOVR INTELLIGENCE administrator status. Read-only. Everything shown comes from records and settings (the worker's
// heartbeat, the job queue, the usage ledger); the API never calls the model or a provider, so a component is only shown as
// healthy when the worker has reported it. Nothing here is a secret, a prompt or evidence. The page is for holders of
// ai_gateway:manage; anyone else sees a plain notice and the API refuses the request anyway.
import Link from 'next/link';
import { useCallback, useState } from 'react';
import { Gauge } from 'lucide-react';
import { PageHeader, Tag } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, fmt } from '@/foundation/ui/pilot';
import { ApiErrorState, LoadingState } from '@/foundation/ui/states';
import { useResource } from '@/foundation/ui/useResource';
import { btn } from '@/components/features/vms/kit';
import { useAction } from '@/foundation/ui/module';
import type { Schemas } from '@/foundation/api/client';
import { nhaiApi } from '../../insights/api';

type State = Schemas['NhaiStatusCheck']['state'];
const TONE: Record<State, 'good' | 'warning' | 'critical' | 'neutral'> = {
    healthy: 'good', degraded: 'warning', unavailable: 'critical', unconfigured: 'neutral', disabled: 'neutral', unknown: 'neutral',
};
const WORDS: Record<State, string> = {
    healthy: 'Healthy', degraded: 'Degraded', unavailable: 'Unavailable', unconfigured: 'Not configured', disabled: 'Disabled', unknown: 'Not known',
};
const GATE: Record<Schemas['NhaiExternalGate']['state'], string> = {
    closed: 'Closed. Nothing leaves the platform.',
    open_without_approved_types: 'Switched on, but no evidence type is approved, so nothing can be sent.',
    open: 'Switched on. Approved evidence types are sent to NVIDIA after redaction.',
};

const pill = (s: State) => <StatusPill tone={TONE[s]} label={WORDS[s]} />;

function OrgControls({ orgId, approved }: { orgId: string | null; approved: string[] }) {
    const res = useResource(useCallback(() => nhaiApi.orgControls(orgId), [orgId]));
    const act = useAction();
    const [draft, setDraft] = useState<Schemas['NhaiOrgControlsSet'] | null>(null);
    const cur = draft ?? (res.data ? { ai_enabled: res.data.ai_enabled, blocked_ref_types: res.data.blocked_ref_types } : null);
    if (res.error) return <ApiErrorState error={res.error} onRetry={res.reload} />;
    if (!cur) return <LoadingState label="Loading AI controls" />;
    const toggle = (t: string) => setDraft({ ...cur, blocked_ref_types: cur.blocked_ref_types.includes(t) ? cur.blocked_ref_types.filter((x) => x !== t) : [...cur.blocked_ref_types, t] });
    return (
        <Card>
            <SectionTitle title="This organization's AI controls" hint="An organization can only narrow what the platform sends to NVIDIA" />
            <div className="mt-3 space-y-3 text-sm" data-testid="nhai-org-controls">
                <label className="flex items-center gap-2"><input type="checkbox" checked={cur.ai_enabled} onChange={(e) => setDraft({ ...cur, ai_enabled: e.target.checked })} />
                    AI analysis is on for this organization</label>
                <fieldset className="text-xs"><legend className="text-foreground-muted mb-1">Block these evidence types</legend>
                    <div className="flex flex-wrap gap-x-4 gap-y-1">{approved.map((t) => (
                        <label key={t} className="flex items-center gap-1"><input type="checkbox" checked={cur.blocked_ref_types.includes(t)} onChange={() => toggle(t)} />{t.replace(/_/g, ' ')}</label>))}</div>
                </fieldset>
                {act.notice}
                <button className={btn('primary')} disabled={act.busy || !draft}
                    onClick={() => void act.run(async () => { await nhaiApi.setOrgControls(orgId, cur); setDraft(null); res.reload(); }, 'AI controls saved')}>Save controls</button>
            </div>
        </Card>
    );
}

function Status({ d, orgId }: { d: Schemas['NhaiAdminStatus']; orgId: string | null }) {
    const b = d.budget;
    return (
        <div className="space-y-5" data-testid="nhai-admin" data-state={d.service}>
            <div className="grid gap-5 lg:grid-cols-[repeat(2,minmax(0,1fr))]">
                <Card>
                    <SectionTitle title="Service" hint={`Active organization · generated ${fmt(d.generated_at)}`} />
                    <div className="mt-3 space-y-2 text-sm">
                        <p className="flex flex-wrap items-center gap-2">NHAAI service {pill(d.service)}</p>
                        <p className="flex flex-wrap items-center gap-2" data-testid="nhai-admin-worker">Worker {pill(d.worker.state)}
                            <span className="text-xs text-foreground-muted wrap-any">{d.worker.detail}</span></p>
                        <p className="flex flex-wrap items-center gap-2" data-testid="nhai-admin-backend">Backend <Tag>{d.backend_name}</Tag>{pill(d.backend.state)}
                            {d.model && <Tag>{d.model}</Tag>}</p>
                        <p className="text-xs text-foreground-muted wrap-any">{d.backend.detail}</p>
                        <p className="text-xs text-foreground-muted">The API does not call the model. Backend state comes from the worker&apos;s own heartbeat
                            {d.worker_last_seen_at ? `, last seen ${fmt(d.worker_last_seen_at)}` : ', which has not been received'}.</p>
                    </div>
                </Card>
                <Card>
                    <SectionTitle title="Outbound evidence (NVIDIA)" hint="Evidence sent to NVIDIA, the only AI provider" />
                    <div className="mt-3 space-y-2 text-sm" data-testid="nhai-admin-gate" data-state={d.external_gate.state}>
                        <p>{GATE[d.external_gate.state]}</p>
                        <p className="text-xs text-foreground-muted">Provider implemented: {d.external_gate.provider_implemented ? 'yes' : 'no'} · approved evidence types:
                            {' '}{d.external_gate.approved_ref_types.length ? d.external_gate.approved_ref_types.join(', ') : 'none'}</p>
                        <p className="text-xs text-foreground-muted">Never sent, whatever is approved: {d.external_gate.never_external_ref_types.join(', ')}.</p>
                    </div>
                </Card>
            </div>
            <div className="grid gap-5 lg:grid-cols-[repeat(2,minmax(0,1fr))]">
                <Card>
                    <SectionTitle title="Job queue" hint="This organization" />
                    <p className="mt-3 text-sm" data-testid="nhai-admin-queue">{d.queued} waiting{d.oldest_queued_seconds != null ? ` (oldest ${Math.round(d.oldest_queued_seconds / 60)} min)` : ''} · {d.running} running ·
                        last 24 h: {d.succeeded_24h} succeeded, {d.failed_24h} failed</p>
                    <p className="mt-2 text-xs text-foreground-muted">Last success {d.last_success_at ? fmt(d.last_success_at) : 'never'} · last failure {d.last_failure_at ? fmt(d.last_failure_at) : 'none'}
                        {d.last_failure_code ? ` (${d.last_failure_code.replace(/_/g, ' ')})` : ''}</p>
                </Card>
                <Card>
                    <SectionTitle title="Token use" hint="This organization, today (UTC); metered, no cap" />
                    <div className="mt-3 text-sm space-y-1" data-testid="nhai-admin-budget" data-state={b.state}>
                        <p>{b.used_today.toLocaleString()} tokens used today</p>
                        <p className="text-xs text-foreground-muted">There is no daily or per-organization token cap (owner decision). Usage is recorded for reporting.</p>
                    </div>
                </Card>
            </div>
            <Card>
                <SectionTitle title="Usage, last 7 days" hint={d.usage_retention_days ? `Rows kept ${d.usage_retention_days} days` : 'Rows are kept until a retention period is approved (DEC-12)'} />
                <div className="mt-3">
                    <DataTable testid="nhai-admin-usage" rows={d.usage_7d} rowKey={(r) => r.day} empty="No inference requests recorded for this organization in the last 7 days." columns={[
                        { key: 'd', header: 'Day (UTC)', render: (r) => <span className="text-xs">{r.day}</span> },
                        { key: 'n', header: 'Requests', render: (r) => <span className="text-xs">{r.requests}</span> },
                        { key: 'p', header: 'Prompt tokens', render: (r) => <span className="text-xs">{r.prompt_tokens.toLocaleString()}</span> },
                        { key: 'c', header: 'Completion tokens', render: (r) => <span className="text-xs">{r.completion_tokens.toLocaleString()}</span> },
                    ]} />
                </div>
                {d.outcomes_24h.length > 0 && (
                    <p className="mt-3 text-xs text-foreground-muted" data-testid="nhai-admin-outcomes">Last 24 h by outcome: {d.outcomes_24h.map((o) => `${o.outcome.replace(/_/g, ' ')} ${o.count}`).join(' · ')}</p>
                )}
            </Card>
            <Card>
                <SectionTitle title="Configuration readiness" hint="What is set, what is waiting for a management decision" />
                <div className="mt-3">
                    <DataTable testid="nhai-admin-checks" rows={d.checks} rowKey={(c) => c.key} empty="No checks." columns={[
                        { key: 'l', header: 'Item', render: (c) => <span className="text-sm">{c.label}</span> },
                        { key: 's', header: 'State', render: (c) => pill(c.state) },
                        { key: 'd', header: 'Detail', render: (c) => <span className="text-xs text-foreground-muted wrap-any">{c.detail}</span> },
                    ]} />
                </div>
            </Card>
        </div>
    );
}

export default function NhaiStatusPage() {
    const { orgId, can } = useSession();
    const allowed = can('ai_gateway:manage');
    const status = useResource(useCallback(() => (allowed ? nhaiApi.adminStatus(orgId) : Promise.resolve(null)), [orgId, allowed]));
    return (
        <>
            <PageHeader title="NHAAI service status" icon={Gauge}
                description="Worker, backend, queue, usage and the external-inference gate for NHAAI, powered by NOVR INTELLIGENCE. Read-only. Built from records, never from a live call, and never showing keys, prompts or evidence." />
            <p className="text-xs"><Link className="underline" href="/app/nhai">Back to NHAAI analysis</Link></p>
            {!allowed
                ? <Card><p className="text-sm" data-testid="nhai-admin-denied">This page is for administrators who manage the AI gateway.</p></Card>
                : status.error ? <ApiErrorState error={status.error} onRetry={status.reload} />
                    : status.data === undefined ? <LoadingState label="Loading NHAAI status" />
                        : status.data ? <><Status d={status.data} orgId={orgId} /><OrgControls orgId={orgId} approved={status.data.external_gate.approved_ref_types} /></> : null}
        </>
    );
}
