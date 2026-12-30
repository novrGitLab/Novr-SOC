'use client';

// Discover, review and assess. Once the organization has accepted the scanning agreement, discovery, inventory and assessment of a registered
// network run automatically; this panel also starts a run, adds hosts and scans chosen hosts (one or many) on demand.
import Link from 'next/link';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Radar, ScanSearch, XCircle } from 'lucide-react';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import { EmptyState, btn } from '@/components/features/vms/kit';
import { DataTable, Field, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { vmsxApi } from '@/foundation/api/modules';
import { PROFILES, RUN_STATE, networksApi, type DiscoveryProfile, type DiscoveryRun, type HostView, type NetworkDetail } from '../api';

const STATUS_TONE = { up: 'good', not_seen: 'neutral' } as const;
const SCAN_TONE = { discovered: 'neutral', queued: 'neutral', scanning: 'neutral', completed: 'good', failed: 'critical', cancelled: 'neutral' } as const;
const SCAN_LABEL = { discovered: 'Discovered', queued: 'Queued', scanning: 'Scanning', completed: 'Completed', failed: 'Failed', cancelled: 'Cancelled' } as const;

export function Discovery({ orgId, detail, can, onChange }: { orgId: string | null; detail: NetworkDetail; can: (p: string) => boolean; onChange: () => void }) {
    const n = detail.network;
    const manage = can('networks:manage');
    const act = useAction();
    const runs = useResource(useCallback(() => networksApi.discoveryRuns(orgId, n.id), [orgId, n.id]));
    const hosts = useResource(useCallback(() => networksApi.hosts(orgId, n.id), [orgId, n.id]));
    const [profile, setProfile] = useState<DiscoveryProfile>('common');
    const [confirmDiscovery, setConfirmDiscovery] = useState(false);
    const [selected, setSelected] = useState<Set<string>>(new Set());
    const [q, setQ] = useState('');
    const [scanOpen, setScanOpen] = useState(false);
    const [scanProfile, setScanProfile] = useState<'standard' | 'full'>('standard');
    const [scanKey, setScanKey] = useState('');
    const [scanLog, setScanLog] = useState<{ address: string; ok: boolean; text: string }[]>([]);
    const latest = runs.data?.items[0];
    const active = latest && (latest.status === 'queued' || latest.status === 'running');
    useEffect(() => {
        if (!active) return;
        const t = setInterval(() => { runs.reload(); hosts.reload(); }, 5000);
        return () => clearInterval(t);
    }, [active, runs, hosts]);

    const rows = useMemo(() => {
        const all = hosts.data?.items ?? [];
        const s = q.trim().toLowerCase();
        return s ? all.filter((h) => [h.address, h.hostname, h.mac_address ?? '', h.os_guess].some((v) => v.toLowerCase().includes(s))) : all;
    }, [hosts.data, q]);
    const picked = (hosts.data?.items ?? []).filter((h) => selected.has(h.id));
    const toggle = (id: string) => setSelected((s) => { const x = new Set(s); if (x.has(id)) x.delete(id); else x.add(id); return x; });
    const allVisible = rows.length > 0 && rows.every((h) => selected.has(h.id));
    const ready = n.state === 'ready';
    const canDiscover = manage && n.status === 'active' && n.cidrs_approved > 0 && n.connectors_online > 0;
    const why = !n.cidrs_approved ? 'Add an address range first.' : n.connectors_online === 0 ? 'No connector is online.' : n.status !== 'active' ? 'The network is disabled.' : '';

    const start = () => act.run(async () => { await networksApi.startDiscovery(orgId, n.id, profile); setConfirmDiscovery(false); runs.reload(); onChange(); },
        'Discovery requested. The connector picks it up on its next report (within a minute).');
    const addInventory = () => act.run(async () => { const r = await networksApi.addToInventory(orgId, n.id, picked.map((h) => h.id)); hosts.reload(); return r; },
        (r) => `${r.created} added to the inventory, ${r.linked} already there.`);

    // Scan the chosen hosts through the existing assessment service (Greenbone). Hosts not yet in the inventory are added first (no duplicates).
    // The platform refuses a host that is already queued or running, is protected, or unreachable, and says why.
    const scan = async () => {
        setScanLog([]);
        const out: { address: string; ok: boolean; text: string }[] = [];
        try {
            const need = picked.filter((h) => !h.asset_id);
            const added = need.length ? (await networksApi.addToInventory(orgId, n.id, need.map((h) => h.id))).assets : {};
            const ids = new Map(picked.map((h) => [h.id, h.asset_id ?? added[h.id]] as const));
            const res = await vmsxApi.createAssessment(orgId, { idempotency_key: `${scanKey}`, asset_ids: [...ids.values()].filter((v): v is string => !!v), targets: [], profile: scanProfile });
            for (const s of res.scans) out.push({ address: `${s.targets.length} host${s.targets.length === 1 ? '' : 's'}`, ok: true, text: `Scan queued (${s.state}).` });
            for (const r of res.refused) out.push({ address: r.target, ok: false, text: r.reason });
        } catch (e) { out.push({ address: 'Request', ok: false, text: e instanceof Error ? e.message : 'Not accepted' }); }
        setScanLog(out);
        hosts.reload();
    };

    return (
        <>
            <Card data-testid="network-discovery">
                <SectionTitle title="Discover assets" hint="A connector inside the network looks for live hosts and open services in your approved ranges. Discovery does not scan for vulnerabilities" />
                {act.notice}
                {manage ? (
                    <div className="mt-3 flex flex-wrap items-end gap-3">
                        <Field label="What to look for">
                            <select className="rounded-md border border-border bg-card px-2 py-1.5 text-sm" value={profile} onChange={(e) => setProfile(e.target.value as DiscoveryProfile)} data-testid="discovery-profile">
                                {PROFILES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                            </select>
                        </Field>
                        <label className="flex items-center gap-2 text-xs max-w-md"><input type="checkbox" checked={confirmDiscovery} onChange={(e) => setConfirmDiscovery(e.target.checked)} data-testid="discovery-confirm" />
                            I confirm the owner of this network expects discovery of its approved ranges.</label>
                        <button className={btn('primary', 'md')} disabled={act.busy || !canDiscover || !confirmDiscovery || !!active} onClick={() => void start()} data-testid="start-discovery"><Radar className="w-3.5 h-3.5" aria-hidden />Start discovery</button>
                        {why && <span className="text-[11px] text-foreground-muted">{why}</span>}
                    </div>
                ) : <p className="mt-2 text-xs text-foreground-muted">You can view discovery results. Starting discovery needs the networks:manage permission.</p>}
                <p className="mt-2 text-[11px] text-foreground-muted">{PROFILES.find((p) => p[0] === profile)?.[2]} Only addresses inside approved ranges are probed, one run at a time, at most 1,024 addresses.</p>
                {!ready && <p className="mt-1 text-[11px] text-foreground-muted">Discovery runs from the connector and does not need the scanner path. Scanning does: it works only when the network is Ready.</p>}
                {latest && (
                    <div className="mt-3 flex flex-wrap items-center gap-2 text-xs" data-testid="discovery-latest">
                        <StatusPill tone={RUN_STATE[latest.status].tone} label={RUN_STATE[latest.status].label} />
                        <span>{latest.profile} · {latest.cidrs.join(', ')}</span>
                        <span className="text-foreground-muted">{latest.addresses_probed} of {latest.addresses_total} addresses · {latest.hosts_up} hosts up · {latest.services_open} open services · {fmt(latest.created_at)}</span>
                        {latest.detail && <span className="text-red">{latest.detail}</span>}
                        {active && manage && <button className={btn('ghost')} onClick={() => void act.run(async () => { await networksApi.cancelDiscovery(orgId, n.id, latest.id); runs.reload(); }, 'Discovery cancelled.')}><XCircle className="w-3.5 h-3.5" aria-hidden />Cancel</button>}
                    </div>
                )}
                {runs.data && runs.data.items.length > 1 && (
                    <details className="mt-3"><summary className="text-xs cursor-pointer text-foreground-muted">Discovery history ({runs.data.items.length})</summary>
                        <div className="mt-2"><DataTable<DiscoveryRun> rows={runs.data.items} rowKey={(r) => r.id} caption="Discovery runs" columns={[
                            { key: 'when', header: 'Requested', render: (r) => fmt(r.created_at) },
                            { key: 'by', header: 'By', render: (r) => r.requested_label || '—' },
                            { key: 'p', header: 'What', render: (r) => r.profile },
                            { key: 's', header: 'Outcome', render: (r) => <StatusPill tone={RUN_STATE[r.status].tone} label={RUN_STATE[r.status].label} /> },
                            { key: 'h', header: 'Hosts / services', render: (r) => `${r.hosts_up} / ${r.services_open}` },
                            { key: 'd', header: 'Notes', render: (r) => r.detail || '' },
                        ]} /></div>
                    </details>
                )}
            </Card>

            <Loaded title="Discovered hosts" hint="What the connector observed. A host not seen in the latest completed run stays listed as Not seen" data={hosts.data} error={hosts.error} reload={hosts.reload} testid="network-hosts">
                {(d) => (
                    <>
                        <div className="flex flex-wrap items-end gap-2 mb-3">
                            <Field label="Search"><TextInput value={q} onChange={(e) => setQ(e.target.value)} placeholder="address, name, MAC, OS" data-testid="host-search" /></Field>
                            {manage && can('assets:manage') && <button className={btn('secondary', 'md')} disabled={act.busy || picked.length === 0} onClick={() => void addInventory()} data-testid="add-to-inventory">Add selected to inventory ({picked.length})</button>}
                            {can('vms:scan') && <button className={btn('primary', 'md')} disabled={picked.length === 0} onClick={() => { setScanKey(`ui-${crypto.randomUUID()}`); setScanOpen(true); setScanLog([]); }} data-testid="scan-selected"><ScanSearch className="w-3.5 h-3.5" aria-hidden />Scan selected ({picked.length})</button>}
                        </div>
                        {d.items.length === 0 ? <EmptyState compact title="Nothing discovered yet. Start a discovery run above." /> : (
                            <DataTable<HostView> rows={rows} rowKey={(h) => h.id} caption="Discovered hosts" columns={[
                                { key: 'sel', header: '', render: (h) => <input type="checkbox" checked={selected.has(h.id)} onChange={() => toggle(h.id)} aria-label={`Select ${h.address}`} /> },
                                { key: 'a', header: 'Address', render: (h) => <Link href={`/app/networks/${n.id}/hosts/${h.id}`} className="font-semibold text-purple hover:underline">{h.address}</Link> },
                                { key: 'n', header: 'Name', render: (h) => h.hostname || '—' },
                                { key: 'm', header: 'MAC', render: (h) => h.mac_address ? <code className="text-xs">{h.mac_address}</code> : '—' },
                                { key: 'o', header: 'System (guess)', render: (h) => h.os_guess ? `${h.os_guess} · ${h.os_confidence}` : '—' },
                                { key: 'sv', header: 'Open services', render: (h) => <span className="tabular-nums">{h.services_open}</span> },
                                { key: 'f', header: 'Open findings', render: (h) => <span className="tabular-nums">{h.open_findings}</span> },
                                { key: 'st', header: 'Status', render: (h) => <StatusPill tone={STATUS_TONE[h.status]} label={h.status === 'up' ? 'Seen' : 'Not seen'} /> },
                                { key: 'sc', header: 'Assessment', render: (h) => <StatusPill tone={SCAN_TONE[h.scan_state]} label={SCAN_LABEL[h.scan_state]} /> },
                                { key: 'inv', header: 'Inventory', render: (h) => h.asset_id ? <Link href={`/app/assets/${h.asset_id}`} className="text-purple hover:underline">Asset</Link> : '—' },
                                { key: 'ls', header: 'Last seen', render: (h) => fmt(h.last_seen_at) },
                            ]} />
                        )}
                        {rows.length > 0 && <label className="mt-2 flex items-center gap-2 text-xs"><input type="checkbox" checked={allVisible} onChange={() => setSelected(allVisible ? new Set() : new Set(rows.map((h) => h.id)))} />Select all shown ({rows.length})</label>}
                    </>
                )}
            </Loaded>

            {scanOpen && (
                <Card data-testid="scan-panel">
                    <SectionTitle title={`Scan ${picked.length} host${picked.length === 1 ? '' : 's'}`} hint="Covered by your organization's scanning agreement. Vulnerability assessment only; the platform's safeguards still apply" />
                    <p className="mt-2 text-xs">Hosts: {picked.map((h) => h.address).join(', ')}</p>
                    {!ready && <p className="mt-2 text-xs text-red">This network is not Ready, so the scanner cannot reach it yet. The platform will refuse these scans until it is.</p>}
                    <div className="mt-3 flex flex-wrap items-end gap-3">
                        <Field label="Depth"><select className="rounded-md border border-border bg-card px-2 py-1.5 text-sm" value={scanProfile} onChange={(e) => setScanProfile(e.target.value as 'standard' | 'full')}><option value="standard">Standard</option><option value="full">Full (slower, more intrusive)</option></select></Field>
                    </div>
                    <div className="mt-3 flex gap-2">
                        <button className={btn('primary', 'md')} disabled={picked.length === 0} onClick={() => void scan()} data-testid="approve-and-scan">Start scan</button>
                        <button className={btn('secondary', 'md')} onClick={() => setScanOpen(false)}>Close</button>
                    </div>
                    {scanLog.length > 0 && <ul className="mt-3 text-xs space-y-1" data-testid="scan-log">{scanLog.map((l) => <li key={l.address}><StatusPill tone={l.ok ? 'good' : 'critical'} label={l.ok ? 'Queued' : 'Refused'} /> <code>{l.address}</code> {l.text}</li>)}</ul>}
                    <p className="mt-3 text-[11px] text-foreground-muted">Progress and findings: <Link href="/app/vms" className="text-purple hover:underline">Vulnerability management</Link>. Findings also appear on each host.</p>
                </Card>
            )}
        </>
    );
}
