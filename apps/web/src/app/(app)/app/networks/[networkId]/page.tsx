'use client';

// One private network: information, authorized ranges (approval is a platform decision), connectors and their health, assets inside
// the approved ranges, scan scope (separate from registration) and the activity timeline. Every control calls the API.
import Link from 'next/link';
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { ArrowLeft, Cable, Plus, RefreshCw } from 'lucide-react';
import { ConfirmDialog, EmptyState, PageHeader, Timeline, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { ApiErrorState, LoadingState } from '@/foundation/ui/states';
import { DataTable, Field, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { CONNECTION, CONNECTOR_STATE, EVENT_LABEL, LAN_STATE, NETWORK_STATE, RANGE_STATE, envLabel, eventTone, networksApi, rangeProblem, type CidrView, type ConnectorInstall, type ConnectorView } from '../api';
import { InstallPanel } from '../_components/InstallPanel';
import { Discovery } from '../_components/Discovery';
import { ScanAgreement } from '../_components/ScanAgreement';

export default function NetworkDetailPage() {
    const { networkId } = useParams<{ networkId: string }>();
    const { orgId, can } = useSession();
    const router = useRouter();
    const detail = useResource(useCallback(() => networksApi.get(orgId, networkId), [orgId, networkId]));
    const events = useResource(useCallback(() => networksApi.events(orgId, networkId), [orgId, networkId]));
    const assets = useResource(useCallback(() => (can('assets:read') ? networksApi.assets(orgId, networkId) : Promise.resolve(null)), [orgId, networkId, can]));
    const scope = useResource(useCallback(() => (can('vms:read') ? networksApi.scanScope(orgId, networkId) : Promise.resolve(null)), [orgId, networkId, can]));
    const act = useAction();
    const [install, setInstall] = useState<ConnectorInstall | null>(null);
    const [confirm, setConfirm] = useState<null | { kind: 'revoke'; c: ConnectorView } | { kind: 'delete' } | { kind: 'reject'; r: CidrView }>(null);
    const [newRange, setNewRange] = useState('');
    const [connName, setConnName] = useState('');
    const [vHost, setVHost] = useState('');
    const [vPort, setVPort] = useState('22');
    const manage = can('networks:manage');
    const approve = can('networks:approve');
    const d = detail.data;
    const refreshAll = () => { detail.reload(); events.reload(); assets.reload(); scope.reload(); };
    // A connector that has not enrolled yet is watched, so its state changes without a manual refresh.
    const waiting = d?.connectors.some((c) => c.state === 'pending' || c.state === 'offline');
    useEffect(() => {
        if (!waiting) return;
        const t = setInterval(() => { detail.reload(); }, 15000);
        return () => clearInterval(t);
    }, [waiting, detail]);

    if (detail.error) return <><PageHeader title="Private network" icon={Cable} /><ApiErrorState error={detail.error} onRetry={detail.reload} /></>;
    if (!d) return <><PageHeader title="Private network" icon={Cable} /><LoadingState label="Loading network" /></>;
    const n = d.network;
    const conn = CONNECTION[n.connection];

    const decide = (r: CidrView, decision: 'approve' | 'reject') =>
        act.run(async () => { await networksApi.decide(orgId, n.id, r.id, decision); refreshAll(); }, decision === 'approve' ? `${r.cidr} approved.` : `${r.cidr} rejected.`);
    const addRange = async (e: FormEvent) => {
        e.preventDefault();
        const p = rangeProblem(newRange);
        if (p) return act.setMsg({ ok: false, text: p });
        const ok = await act.run(() => networksApi.addCidr(orgId, n.id, newRange.trim()), 'Range requested. It waits for approval.');
        if (ok) { setNewRange(''); refreshAll(); }
    };
    const addConnector = async (name: string) => {
        const r = await act.run(() => networksApi.addConnector(orgId, n.id, name), 'Connector added. Run the install command on its server.');
        if (r) { setInstall(r); setConnName(''); refreshAll(); }
    };
    const reissue = async (c: ConnectorView) => {
        const r = await act.run(() => networksApi.reissue(orgId, n.id, c.id), 'New install command issued. Earlier commands no longer work.');
        if (r) { setInstall(r); refreshAll(); }
    };

    return (
        <>
            <PageHeader title={n.name} icon={Cable}
                description={n.description || undefined}
                meta={<><StatusPill tone={conn.tone} label={conn.label} /><span>{envLabel(n.environment)}</span><span>Registered {fmt(n.created_at)}</span></>}
                actions={<>
                    <Link href="/app/networks" className={btn('secondary')}><ArrowLeft className="w-3.5 h-3.5" aria-hidden />All networks</Link>
                    {manage && <button className={btn('secondary')} disabled={act.busy} data-testid="toggle-network"
                        onClick={() => void act.run(async () => { await networksApi.update(orgId, n.id, { status: n.status === 'active' ? 'disabled' : 'active' }); refreshAll(); },
                            n.status === 'active' ? 'Network disabled. Its access paths were removed.' : 'Network enabled.')}>{n.status === 'active' ? 'Disable' : 'Enable'}</button>}
                    {manage && <button className={btn('danger')} onClick={() => setConfirm({ kind: 'delete' })} data-testid="delete-network">Delete</button>}
                </>} />
            {act.notice}
            <Card data-testid="network-state">
                <SectionTitle title="Readiness" hint="Ready only when a connector reports in, its peer is connected, access exists for every approved range and the connector reached a host in the network" />
                <div className="mt-2 flex flex-wrap items-center gap-2 text-sm">
                    <StatusPill tone={NETWORK_STATE[n.state].tone} label={NETWORK_STATE[n.state].label} />
                    <span className="text-xs text-foreground-muted" data-testid="network-state-reason">{n.state_reason}</span>
                </div>
                <p className="mt-2 text-[11px] text-foreground-muted">
                    {n.last_sync_at ? `Access last matched ${fmt(n.last_sync_at)}.` : 'Access has not been matched yet.'}
                    {n.last_sync_error ? ` The last attempt failed: ${n.last_sync_error}` : ''}
                </p>
                {n.routing_model === 'legacy' && manage && (
                    <div className="mt-3 flex flex-wrap items-center gap-2" data-testid="network-upgrade">
                        <span className="text-xs">This network still uses the first routing model.</span>
                        <button className={btn('secondary')} disabled={act.busy}
                            onClick={() => void act.run(async () => { await networksApi.upgrade(orgId, n.id); refreshAll(); }, 'Routing model upgraded. The earlier access path was removed after the new one was created.')}>Upgrade routing</button>
                    </div>
                )}
                {manage && n.cidrs_approved > 0 && (
                    <form className="mt-3 flex flex-wrap items-end gap-2" data-testid="network-verification"
                        onSubmit={(e) => { e.preventDefault(); void act.run(async () => { await networksApi.setVerification(orgId, n.id, vHost.trim(), Number(vPort)); refreshAll(); }, 'Verification host saved. The connector checks it on its next report.'); }}>
                        <Field label="Verification host (inside an approved range)"><TextInput value={vHost} onChange={(e) => setVHost(e.target.value)} placeholder={n.verify_target ?? '192.168.10.20'} data-testid="verify-host" /></Field>
                        <Field label="TCP port"><TextInput value={vPort} onChange={(e) => setVPort(e.target.value)} placeholder={String(n.verify_port ?? 22)} inputMode="numeric" data-testid="verify-port" /></Field>
                        <button className={btn('secondary', 'md')} disabled={act.busy || !vHost.trim() || !/^\d{1,5}$/.test(vPort)}>Save and check</button>
                        {n.verify_target && <span className="text-[11px] text-foreground-muted">Current: {n.verify_target}:{n.verify_port}</span>}
                    </form>
                )}
            </Card>
            <Card data-testid="network-workflow">
                <ol className="flex flex-wrap gap-x-4 gap-y-1 text-[11px]">
                    {([['Connect the network', d.connectors.length > 0], ['Verify the connector', n.connectors_online > 0], ['Verify LAN reachability', n.state === 'ready'],
                        ['Discover assets', (events.data?.items ?? []).some((e) => e.kind === 'discovery_requested')], ['Review and add to inventory', false], ['Approve a scan scope', false],
                        ['Scan selected hosts', false], ['Review findings', false]] as [string, boolean][]).map(([label, done], i) => (
                        <li key={label} className={done ? 'text-green font-semibold' : 'text-foreground-muted'}>{i + 1}. {label}{done ? ' ✓' : ''}</li>))}
                </ol>
            </Card>
            {d.service.state !== 'ready' && <Card><p className="text-xs"><strong>Connectors are not available yet.</strong> <span className="text-foreground-muted">{d.service.detail}</span></p></Card>}

            <Card data-testid="network-ranges">
                <SectionTitle title="Authorized address ranges" hint="A range carries no traffic until a platform administrator approves it. Approval is separate from scanning authorization" />
                <div className="mt-3">
                    <DataTable<CidrView> rows={d.cidrs} rowKey={(r) => r.id} caption="Address ranges" empty="No ranges registered." columns={[
                        { key: 'cidr', header: 'Range', render: (r) => <code className="text-xs">{r.cidr}</code> },
                        { key: 'st', header: 'Status', render: (r) => <StatusPill tone={RANGE_STATE[r.status].tone} label={RANGE_STATE[r.status].label} /> },
                        { key: 'path', header: 'Access path', render: (r) => (r.status === 'approved' ? (r.routed ? 'Ready' : 'Not created yet') : '—') },
                        { key: 'by', header: 'Decided', render: (r) => (r.decided_at ? `${r.decided_label || 'Platform'} · ${fmt(r.decided_at)}` : '—') },
                        { key: 'act', header: '', render: (r) => (
                            <div className="flex flex-wrap gap-1.5">
                                {approve && r.status !== 'approved' && <button className={btn('primary')} disabled={act.busy} onClick={() => void decide(r, 'approve')} data-testid="approve-range">Approve</button>}
                                {approve && r.status === 'pending' && <button className={btn('secondary')} disabled={act.busy} onClick={() => void decide(r, 'reject')}>Reject</button>}
                                {approve && r.status === 'approved' && <button className={btn('secondary')} disabled={act.busy} onClick={() => setConfirm({ kind: 'reject', r })}>Withdraw approval</button>}
                                {manage && <button className={btn('ghost')} disabled={act.busy} onClick={() => void act.run(async () => { await networksApi.removeCidr(orgId, n.id, r.id); refreshAll(); }, `${r.cidr} removed.`)}>Remove</button>}
                            </div>) },
                    ]} />
                    {manage && (
                        <form onSubmit={(e) => void addRange(e)} className="mt-3 flex flex-wrap items-end gap-2">
                            <Field label="Request another range"><TextInput value={newRange} onChange={(e) => setNewRange(e.target.value)} placeholder="192.168.20.0/24" data-testid="new-range" /></Field>
                            <button className={btn('secondary', 'md')} disabled={act.busy || !newRange.trim()}><Plus className="w-3.5 h-3.5" aria-hidden />Request range</button>
                        </form>
                    )}
                </div>
            </Card>

            <Card data-testid="network-connectors">
                <SectionTitle title="Connectors" hint="A Linux server inside the network that carries approved traffic and reports its health"
                    action={<button className={btn('ghost')} onClick={() => { void networksApi.sync(orgId, n.id).then(() => refreshAll()).catch((e: unknown) => act.setMsg({ ok: false, text: e instanceof Error ? e.message : 'Could not refresh' })); }} title="Match the access paths to the approved ranges"><RefreshCw className="w-3.5 h-3.5" aria-hidden />Refresh access paths</button>} />
                <div className="mt-3">
                    <DataTable<ConnectorView> rows={d.connectors} rowKey={(c) => c.id} caption="Connectors" empty="No connectors yet. Add one to bring this network online." columns={[
                        { key: 'name', header: 'Connector', render: (c) => <span><span className="font-semibold">{c.name}</span>{c.hostname && <span className="block text-[11px] text-foreground-muted">{c.hostname}{c.os ? ` · ${c.os}` : ''}</span>}</span> },
                        { key: 'st', header: 'Health', render: (c) => <StatusPill tone={CONNECTOR_STATE[c.state].tone} label={CONNECTOR_STATE[c.state].label} /> },
                        { key: 'hb', header: 'Last heartbeat', render: (c) => fmt(c.last_seen_at) },
                        { key: 'peer', header: 'Routing peer', render: (c) => c.status !== 'enrolled' ? '—' : !c.peer_joined ? 'Not joined yet' : c.peer_connected === false ? 'Not connected' : c.peer_connected ? (c.routing_peer ? 'Connected' : 'Connected, being set up') : 'Checking' },
                        { key: 'lan', header: 'Network check', render: (c) => c.status !== 'enrolled' ? '—' : <span title={c.lan_detail || undefined}><StatusPill tone={LAN_STATE[c.lan_state].tone} label={LAN_STATE[c.lan_state].label} /></span> },
                        { key: 'v', header: 'Version', render: (c) => c.version || '—' },
                        { key: 'u', header: 'Notes', render: (c) => (c.unapproved_routes.length ? <span className="text-[11px] text-red">Advertises ranges that are not approved: {c.unapproved_routes.join(', ')}. They carry no traffic.</span>
                            : c.state === 'pending' && c.ticket_expires_at ? <span className="text-[11px] text-foreground-muted">Install command valid until {fmt(c.ticket_expires_at)}</span> : '') },
                        { key: 'act', header: '', render: (c) => manage ? (
                            <div className="flex flex-wrap gap-1.5">
                                {c.state === 'pending' && <button className={btn('secondary')} disabled={act.busy} onClick={() => void reissue(c)}>New install command</button>}
                                {c.state !== 'revoked' && c.state !== 'pending' && <button className={btn('danger')} disabled={act.busy} onClick={() => setConfirm({ kind: 'revoke', c })} data-testid="revoke-connector">Revoke</button>}
                                {c.state === 'pending' && <button className={btn('ghost')} disabled={act.busy} onClick={() => setConfirm({ kind: 'revoke', c })}>Cancel</button>}
                                {c.state === 'revoked' && <button className={btn('secondary')} disabled={act.busy} onClick={() => void addConnector(c.name)} data-testid="re-enroll">Re-enroll</button>}
                            </div>) : null },
                    ]} />
                    {manage && n.status === 'active' && (
                        <form onSubmit={(e) => { e.preventDefault(); void addConnector(connName.trim() || `Connector ${d.connectors.length + 1}`); }} className="mt-3 flex flex-wrap items-end gap-2">
                            <Field label="Add a connector"><TextInput value={connName} onChange={(e) => setConnName(e.target.value)} placeholder={`Connector ${d.connectors.length + 1}`} maxLength={120} data-testid="add-connector-name" /></Field>
                            <button className={btn('primary', 'md')} disabled={act.busy} data-testid="add-connector"><Plus className="w-3.5 h-3.5" aria-hidden />Add connector</button>
                        </form>
                    )}
                </div>
            </Card>
            {install && <InstallPanel install={install} current={d.connectors.find((c) => c.id === install.connector.id)} reload={() => { detail.reload(); events.reload(); }} />}

            <ScanAgreement orgId={orgId} can={can} onChange={refreshAll} />
            <Discovery orgId={orgId} detail={d} can={can} onChange={refreshAll} />

            <Loaded title="Network assets" hint="Assets whose address is inside an approved range" data={assets.data === null ? undefined : assets.data} error={assets.error} reload={assets.reload} testid="network-assets">
                {(a) => <DataTable rows={a.items} rowKey={(x) => x.asset_id} caption="Network assets" empty="No assets found inside the approved ranges yet." columns={[
                    { key: 'n', header: 'Asset', render: (x) => <Link href={`/app/assets/${x.asset_id}`} className="font-semibold text-purple hover:underline">{x.name}</Link> },
                    { key: 'a', header: 'Address', render: (x) => <code className="text-xs">{x.address}</code> },
                    { key: 'r', header: 'Range', render: (x) => <code className="text-xs">{x.cidr}</code> },
                ]} />}
            </Loaded>

            {scope.data && (
                <Card data-testid="network-scan-scope">
                    <SectionTitle title="Scan scope" hint="Registering a network never authorizes scanning" />
                    <div className="mt-2 flex flex-wrap items-center gap-2 text-sm">
                        <StatusPill tone={scope.data.scanning_authorized && scope.data.connector_online ? 'good' : 'neutral'} label={scope.data.scanning_authorized ? 'Scope exists' : 'Not authorized'} />
                        <span className="text-xs text-foreground-muted">{scope.data.detail}</span>
                    </div>
                    {scope.data.scopes.length > 0 && <p className="mt-2 text-xs">Scopes: {scope.data.scopes.map((s) => <code key={s} className="mr-2">{s}</code>)}</p>}
                    <Link href="/app/vms/policy" className={`${btn('secondary')} mt-3 inline-flex`}>Open policies and engines</Link>
                </Card>
            )}

            <Loaded title="Activity and audit history" data={events.data} error={events.error} reload={events.reload} testid="network-activity">
                {(e) => e.items.length === 0 ? <EmptyState compact title="No activity yet." />
                    : <Timeline items={e.items.map((x) => ({ id: x.id, at: x.created_at, tone: eventTone(x.kind), title: EVENT_LABEL[x.kind] ?? x.kind.replace(/_/g, ' '), meta: `${fmt(x.created_at)}${x.actor_label ? ` · ${x.actor_label}` : ''}`, body: x.detail }))} />}
            </Loaded>

            <ConfirmDialog open={confirm?.kind === 'revoke'} tone="danger" title={`Revoke ${confirm?.kind === 'revoke' ? confirm.c.name : ''}?`} confirmLabel="Revoke connector"
                body="Its credential stops working immediately and it is removed from the private network. The connector leaves the network and deletes its credential the next time it reports. To bring it back, add a new connector."
                onCancel={() => setConfirm(null)}
                onConfirm={async () => { const c = confirm; setConfirm(null); if (c?.kind === 'revoke') await act.run(async () => { await networksApi.revoke(orgId, n.id, c.c.id); refreshAll(); }, `${c.c.name} revoked.`); }} />
            <ConfirmDialog open={confirm?.kind === 'reject'} tone="danger" title={`Withdraw approval of ${confirm?.kind === 'reject' ? confirm.r.cidr : ''}?`} confirmLabel="Withdraw approval"
                body="Its access path is removed and nothing in this range can be reached through the connector until it is approved again."
                onCancel={() => setConfirm(null)}
                onConfirm={async () => { const c = confirm; setConfirm(null); if (c?.kind === 'reject') await decide(c.r, 'reject'); }} />
            <ConfirmDialog open={confirm?.kind === 'delete'} tone="danger" title={`Delete ${n.name}?`} confirmLabel="Delete network"
                body="The network, its ranges and its access paths are removed. Revoke every enrolled connector first. This cannot be undone; the activity stays in the audit log."
                onCancel={() => setConfirm(null)}
                onConfirm={async () => { setConfirm(null); const ok = await act.run(async () => { await networksApi.remove(orgId, n.id); return true; }); if (ok) router.push('/app/networks'); }} />
        </>
    );
}
