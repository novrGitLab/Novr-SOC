'use client';

// Alert rules: the verified NovrSOC rule catalogue that decides which alerts open or update cases (class A immediate,
// B threshold, C alert only), and the organization's suppressions. Every alert stays stored and searchable either way.
// The catalogue is written only by platform administrators in the platform organization; the API enforces it.
import { useCallback, useState } from 'react';
import { ListChecks } from 'lucide-react';
import { PageHeader, Tag, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { msspApi } from '@/foundation/api/mssp';
import { useSession } from '@/foundation/session/SessionProvider';
import { useAction } from '@/foundation/ui/module';
import { DataTable, Field, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { inputCls } from '@/foundation/ui/sources';
import { useResource } from '@/foundation/ui/useResource';

type Rule = Schemas['RulePolicyUpsert'];
const EMPTY: Rule & { rule_id: string } = { rule_id: '', title: '', classification: 'A', incident_group: '', entity: 'endpoint',
    threshold_count: null, threshold_window_minutes: null, correlation_window_minutes: 1440, reopen_window_minutes: 4320,
    case_severity: null, enabled: false, verified: false, verification_reference: '', notes: '' };
const CLASS: Record<string, string> = { A: 'A: case immediately', B: 'B: case at a threshold', C: 'C: alert only' };

export default function AlertRulesPage() {
    const { orgId, can, session } = useSession();
    const act = useAction();
    const rules = useResource(useCallback(() => msspApi.rules(orgId), [orgId]));
    const sups = useResource(useCallback(() => (can('soar:manage') ? msspApi.suppressions(orgId) : Promise.resolve({ items: [] })), [orgId, can]));
    const [edit, setEdit] = useState<(Rule & { rule_id: string }) | null>(null);
    const [sup, setSup] = useState({ rule_id: '', agent_id: '', src_cidr: '', user_name: '', reason: '', expires_in_hours: 72 });
    const platformAdmin = session.role === 'super_admin';   // the API also requires the platform organization
    return (
        <>
            {act.notice}
            <PageHeader title="Alert rules" icon={ListChecks}
                description="The NovrSOC-operated Endpoint Intelligence rules that open or update cases, how they correlate into incidents, and the organization's suppressions. Alerts outside the catalogue stay searchable and feed Threat Insights; they never open a case on their own." />
            <Loaded title="Verified rule catalogue" data={rules.data} error={rules.error} reload={rules.reload} testid="rule-catalogue"
                action={platformAdmin ? <button className={btn('secondary')} onClick={() => setEdit({ ...EMPTY })}>Add rule</button> : undefined}>
                {(d) => (
                    <>
                        <p className="mb-3 flex flex-wrap items-center gap-2 text-sm">
                            <StatusPill tone={d.state === 'matches' ? 'good' : d.state === 'empty' ? 'neutral' : 'warning'} label={d.state} />
                            <span className="break-words">{d.message}</span>
                        </p>
                        <div className="max-h-[30rem] overflow-y-auto">
                            <DataTable rows={d.items} rowKey={(r) => r.rule_id} empty="No rule is loaded: no alert opens a case automatically." columns={[
                                { key: 'id', header: 'Rule', render: (r) => <span className="font-mono">{r.rule_id}</span> },
                                { key: 't', header: 'Meaning', render: (r) => <span className="break-words">{r.title}</span> },
                                { key: 'c', header: 'Class', render: (r) => <Tag>{CLASS[r.classification]}</Tag> },
                                { key: 'g', header: 'Incident group / entity', className: 'hidden md:table-cell',
                                    render: (r) => <span className="text-xs">{r.incident_group} · {r.entity.replace('_', ' + ')}</span> },
                                { key: 'th', header: 'Threshold', className: 'hidden md:table-cell',
                                    render: (r) => r.classification === 'B' ? <span className="text-xs">{r.threshold_count} in {r.threshold_window_minutes} min</span> : '—' },
                                { key: 'w', header: 'Windows', className: 'hidden lg:table-cell',
                                    render: (r) => <span className="text-xs">join {r.correlation_window_minutes} min · reopen {r.reopen_window_minutes} min</span> },
                                { key: 's', header: 'State', render: (r) => <StatusPill tone={r.verified && r.enabled ? 'good' : 'neutral'}
                                    label={r.verified ? (r.enabled ? 'verified, active' : 'verified, off') : 'unverified'} /> },
                                { key: 'n', header: 'Alerts 30 d', className: 'hidden md:table-cell', render: (r) => <span className="tabular-nums">{r.alerts_30d}</span> },
                                { key: 'x', header: '', render: (r) => platformAdmin ? <button className={btn('ghost')} onClick={() => setEdit({ ...r })}>Edit</button> : null },
                            ]} />
                        </div>
                    </>
                )}
            </Loaded>
            {edit && platformAdmin && (
                <Card>
                    <SectionTitle title={edit.rule_id ? `Rule ${edit.rule_id}` : 'New rule'} hint="Verify against the real Endpoint Intelligence definition before activating" />
                    <div className="mt-3 grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                        <Field label="Rule id"><TextInput value={edit.rule_id} onChange={(e) => setEdit({ ...edit, rule_id: e.target.value.trim() })} /></Field>
                        <Field label="Meaning"><TextInput value={edit.title} onChange={(e) => setEdit({ ...edit, title: e.target.value })} /></Field>
                        <Field label="Incident group"><TextInput value={edit.incident_group} onChange={(e) => setEdit({ ...edit, incident_group: e.target.value })} placeholder="ssh-brute-force" /></Field>
                        <Field label="Class"><select className={inputCls} value={edit.classification}
                            onChange={(e) => setEdit({ ...edit, classification: e.target.value as Rule['classification'] })}>
                            {Object.entries(CLASS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></Field>
                        <Field label="Correlation entity"><select className={inputCls} value={edit.entity} onChange={(e) => setEdit({ ...edit, entity: e.target.value as Rule['entity'] })}>
                            {['endpoint', 'endpoint_source_ip', 'endpoint_user', 'source_ip', 'user'].map((x) => <option key={x} value={x}>{x.replace(/_/g, ' + ')}</option>)}</select></Field>
                        {edit.classification === 'B' && <>
                            <Field label="Threshold count"><TextInput type="number" min={2} value={edit.threshold_count ?? ''} onChange={(e) => setEdit({ ...edit, threshold_count: Number(e.target.value) || null })} /></Field>
                            <Field label="Threshold window (minutes)"><TextInput type="number" min={1} value={edit.threshold_window_minutes ?? ''} onChange={(e) => setEdit({ ...edit, threshold_window_minutes: Number(e.target.value) || null })} /></Field>
                        </>}
                        <Field label="Correlation window (minutes)"><TextInput type="number" value={edit.correlation_window_minutes} onChange={(e) => setEdit({ ...edit, correlation_window_minutes: Number(e.target.value) })} /></Field>
                        <Field label="Reopen window (minutes)"><TextInput type="number" value={edit.reopen_window_minutes} onChange={(e) => setEdit({ ...edit, reopen_window_minutes: Number(e.target.value) })} /></Field>
                        <Field label="Verification reference"><TextInput value={edit.verification_reference} onChange={(e) => setEdit({ ...edit, verification_reference: e.target.value })} placeholder="NovrSIEM manager rule file and hash" /></Field>
                        <label className="flex items-center gap-1"><input type="checkbox" checked={edit.verified} onChange={() => setEdit({ ...edit, verified: !edit.verified })} /> Verified against the real definition</label>
                        <label className="flex items-center gap-1"><input type="checkbox" checked={edit.enabled} onChange={() => setEdit({ ...edit, enabled: !edit.enabled })} /> Active</label>
                    </div>
                    <div className="mt-3 flex gap-2">
                        <button className={btn('primary')} disabled={act.busy || !/^\d{1,10}$/.test(edit.rule_id)} onClick={() => {
                            const { rule_id, ...body } = edit;
                            void act.run(() => msspApi.putRule(orgId, rule_id, body), 'Rule saved.').then((r) => { if (r) { setEdit(null); rules.setData(r); } });
                        }}>Save</button>
                        {edit.rule_id && rules.data?.items.some((r) => r.rule_id === edit.rule_id) && <button className={btn('ghost')} onClick={() =>
                            void act.run(() => msspApi.deleteRule(orgId, edit.rule_id), 'Rule removed.').then((r) => { if (r) { setEdit(null); rules.setData(r); } })}>Remove</button>}
                        <button className={btn('ghost')} onClick={() => setEdit(null)}>Cancel</button>
                    </div>
                </Card>
            )}
            {can('soar:manage') && (
                <Loaded title="Suppressions" hint="Time-bounded; a suppressed alert is stored and searchable but opens no case" data={sups.data} error={sups.error} reload={sups.reload}>
                    {(d) => (
                        <>
                            <div className="max-h-80 overflow-y-auto">
                                <DataTable rows={d.items} rowKey={(x) => x.id} empty="No suppression." columns={[
                                    { key: 'w', header: 'Matches', render: (x) => <span className="text-xs break-words">{[x.rule_id && `rule ${x.rule_id}`, x.agent_id && `agent ${x.agent_id}`, x.src_cidr, x.user_name].filter(Boolean).join(' · ')}</span> },
                                    { key: 'r', header: 'Reason', render: (x) => <span className="text-xs break-words">{x.reason}</span> },
                                    { key: 'e', header: 'Expires', render: (x) => <span className="text-xs">{fmt(x.expires_at)}</span> },
                                    { key: 'h', header: 'Hits', render: (x) => x.hits },
                                    { key: 's', header: 'State', render: (x) => <StatusPill tone={x.active ? 'warning' : 'neutral'} label={x.active ? 'active' : 'ended'} /> },
                                    { key: 'x', header: '', render: (x) => x.active ? <button className={btn('ghost')} onClick={() =>
                                        void act.run(() => msspApi.revokeSuppression(orgId, x.id), 'Suppression revoked.').then(() => sups.reload())}>Revoke</button> : null },
                                ]} />
                            </div>
                            <div className="mt-3 grid grid-cols-1 md:grid-cols-3 gap-2 text-xs">
                                <Field label="Rule id"><TextInput value={sup.rule_id} onChange={(e) => setSup({ ...sup, rule_id: e.target.value })} /></Field>
                                <Field label="Agent id"><TextInput value={sup.agent_id} onChange={(e) => setSup({ ...sup, agent_id: e.target.value })} /></Field>
                                <Field label="Source network (CIDR)"><TextInput value={sup.src_cidr} onChange={(e) => setSup({ ...sup, src_cidr: e.target.value })} /></Field>
                                <Field label="Account"><TextInput value={sup.user_name} onChange={(e) => setSup({ ...sup, user_name: e.target.value })} /></Field>
                                <Field label="Hours"><TextInput type="number" min={1} max={2160} value={sup.expires_in_hours} onChange={(e) => setSup({ ...sup, expires_in_hours: Number(e.target.value) })} /></Field>
                                <Field label="Reason (audited)"><TextInput value={sup.reason} onChange={(e) => setSup({ ...sup, reason: e.target.value })} /></Field>
                            </div>
                            <button className={`${btn('primary')} mt-2`} disabled={act.busy || sup.reason.length < 10}
                                onClick={() => void act.run(() => msspApi.suppress(orgId, sup), 'Suppression created.').then((r) => { if (r) { sups.reload(); setSup({ ...sup, reason: '' }); } })}>Suppress</button>
                        </>
                    )}
                </Loaded>
            )}
        </>
    );
}
