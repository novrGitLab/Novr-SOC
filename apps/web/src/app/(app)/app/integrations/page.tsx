'use client';

// Integrations: one status view over the organization's three source types — Endpoint Intelligence agent endpoints (Endpoint Intelligence), syslog
// senders and vendor API connectors — with setup guidance, test and disconnect. Provider states are honest: a provider
// without an implementation (Cisco APIs in this release) is listed as not implemented, never as connected.
import Link from 'next/link';
import { useCallback, useState } from 'react';
import { Plug } from 'lucide-react';
import { PageHeader, Tag, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill, type Tone } from '@/components/features/vms/ui';
import { msspApi } from '@/foundation/api/mssp';
import type { Schemas } from '@/foundation/api/client';
import { useSession } from '@/foundation/session/SessionProvider';
import { useAction } from '@/foundation/ui/module';
import { DataTable, Field, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { inputCls } from '@/foundation/ui/sources';
import { useResource } from '@/foundation/ui/useResource';

const TONE: Record<string, Tone> = { connected: 'good', pending: 'neutral', stale: 'warning', error: 'critical', disconnected: 'neutral',
    unconfigured: 'neutral', not_supported: 'neutral' };
const TYPE_LABEL: Record<string, string> = { agent: 'Agent', syslog: 'Syslog', api: 'API' };

export default function IntegrationsPage() {
    const { orgId, can, session } = useSession();
    const act = useAction();
    const list = useResource(useCallback(() => msspApi.integrations(orgId), [orgId]));
    const [form, setForm] = useState({ provider: 'microsoft_graph', display_name: '', external_tenant_id: '' });
    const manage = can('endpoints:manage');
    return (
        <>
            {act.notice}
            <PageHeader title="Integrations" icon={Plug}
                description={`Every source that sends ${session.active_org.name}'s security data to NovrSOC: Endpoint Intelligence agent endpoints, syslog forwarding and vendor APIs. Each runs with its own permissions: the collector receives syslog, the connector worker calls vendor APIs, and scanners only scan.`} />
            <Loaded title="Sources" data={list.data} error={list.error} reload={list.reload} testid="integrations">
                {(d) => (
                    <div className="max-h-[32rem] overflow-y-auto">
                        <DataTable rows={d.items} rowKey={(x) => x.id} empty="No source is connected yet." columns={[
                            { key: 't', header: 'Type', render: (x) => <Tag>{TYPE_LABEL[x.type] ?? x.type}</Tag> },
                            { key: 'n', header: 'Source', render: (x) => <div className="min-w-0"><p className="font-semibold break-words">{x.name}</p>
                                <p className="text-[11px] text-foreground-muted break-words">{x.provider} · {x.configuration}</p></div> },
                            { key: 's', header: 'Status', render: (x) => <StatusPill tone={TONE[x.status] ?? 'neutral'} label={x.status.replace('_', ' ')} /> },
                            { key: 'a', header: 'Authentication', className: 'hidden md:table-cell', render: (x) => <span className="text-xs">{x.auth_state || '—'}</span> },
                            { key: 'l', header: 'Last data', render: (x) => <span className="text-xs">{fmt(x.last_success_at)}</span> },
                            { key: 'd', header: 'Received', className: 'hidden md:table-cell', render: (x) => <span className="tabular-nums">{x.data_received}</span> },
                            { key: 'e', header: 'Errors', className: 'hidden lg:table-cell', render: (x) => <span className="text-xs text-red break-words line-clamp-3">{x.error}</span> },
                            { key: 'x', header: '', render: (x) => manage && x.type === 'api' ? (
                                <div className="flex gap-1 flex-wrap">
                                    {x.can_test && <button className={btn('ghost')} disabled={act.busy}
                                        onClick={() => void act.run(() => msspApi.testConnector(orgId, x.id), (r) => `${r.ok ? 'Connected' : 'Not connected'}: ${r.detail}`).then(() => list.reload())}>Test</button>}
                                    {x.can_disconnect && <button className={btn('ghost')} disabled={act.busy}
                                        onClick={() => void act.run(() => msspApi.disconnect(orgId, x.id), 'Disconnected. Also remove the NovrSOC app consent in the provider tenant.').then(() => list.reload())}>Disconnect</button>}
                                </div>) : null },
                        ]} />
                    </div>
                )}
            </Loaded>
            {list.data && (
                <Card>
                    <SectionTitle title="Connect a source" hint="Setup steps per provider. Only implemented providers can be connected." />
                    <div className="mt-3 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
                        {list.data.providers.map((p: Schemas['IntegrationProvider']) => (
                            <div key={p.provider} className="border border-border rounded-xl p-3 min-w-0">
                                <div className="flex items-center justify-between gap-2">
                                    <p className="font-semibold text-sm break-words">{p.label}</p>
                                    <Tag>{TYPE_LABEL[p.type]}</Tag>
                                </div>
                                <p className="mt-1 text-[11px] text-foreground-muted break-words">{p.detail}</p>
                                {!p.implemented && <p className="mt-1"><StatusPill tone="neutral" label="not implemented" /></p>}
                                {p.setup.length > 0 && <ol className="mt-2 list-decimal list-inside text-[11px] space-y-0.5">{p.setup.map((s, i) => <li key={i} className="break-words">{s}</li>)}</ol>}
                                {p.provider === 'wazuh_agent' && can('endpoints:read') && <Link href="/app/onboarding" className={`${btn('ghost')} mt-2`}>Agent onboarding</Link>}
                                {p.provider === 'syslog' && can('users:manage') && <Link href={`/app/admin/organizations/${orgId}?tab=integrations`} className={`${btn('ghost')} mt-2`}>Register senders</Link>}
                            </div>
                        ))}
                    </div>
                    {manage && (
                        <div className="mt-4 flex flex-wrap items-end gap-2">
                            <Field label="Provider">
                                <select className={inputCls} value={form.provider} onChange={(e) => setForm({ ...form, provider: e.target.value })}>
                                    <option value="microsoft_graph">Microsoft 365 (Graph)</option>
                                    <option value="google_workspace">Google Workspace</option>
                                </select>
                            </Field>
                            <Field label="Name"><TextInput value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} placeholder="Contoso Microsoft 365" /></Field>
                            <Field label={form.provider === 'google_workspace' ? 'Admin address' : 'Tenant id or verified domain'}>
                                <TextInput value={form.external_tenant_id} onChange={(e) => setForm({ ...form, external_tenant_id: e.target.value })} /></Field>
                            <button className={btn('primary')} disabled={act.busy || form.display_name.length < 3 || form.external_tenant_id.length < 3}
                                onClick={() => void act.run(() => msspApi.addConnector(orgId, form as Schemas['ConnectorCreate']),
                                    'Connector added. It is verified on the next collection cycle, or use Test.').then((r) => { if (r) list.reload(); })}>Add connector</button>
                        </div>
                    )}
                </Card>
            )}
        </>
    );
}
