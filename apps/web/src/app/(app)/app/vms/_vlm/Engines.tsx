'use client';

// Assessment capabilities: what the platform can do for the organization, in plain language, with a single readiness status each.
// A capability nobody has reported on shows as "Awaiting first report", never as ready. Engine ids, versions and per-layer
// checks stay in the API; the detail of the first layer that is not ok is shown as the status line.
import { useCallback, useState } from 'react';
import { StatusPill, type Tone } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { vlmApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { StateTag } from '@/foundation/ui/module';
import { capability, customerText } from '@/foundation/ui/names';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';

type Row = Schemas['EngineRow'];
export type Readiness = { label: string; tone: Tone; detail: string; ready: boolean };
const LAYERS = ['installed', 'reachable', 'authenticated', 'functional', 'end_to_end'] as const;

/** One plain status for a capability, derived from its separately verified layers (never reported as ready without evidence). */
export function readiness(e: Row): Readiness {
    if (!e.enabled) return { label: 'Not enabled', tone: 'neutral', detail: 'Switched off for this installation.', ready: false };
    const layers = LAYERS.map((k) => e[k]).filter((l) => l.state !== 'not_applicable');
    const bad = layers.find((l) => l.state === 'fail');
    if (bad) return { label: 'Unavailable', tone: 'critical', detail: customerText(bad.detail), ready: false };
    const weak = layers.find((l) => l.state === 'degraded');
    if (weak) return { label: 'Needs attention', tone: 'warning', detail: customerText(weak.detail), ready: false };
    if (e.installed.state === 'ok' && e.reachable.state === 'ok' && e.functional.state === 'ok') {
        return { label: 'Ready', tone: 'good', detail: e.end_to_end.state === 'ok' ? 'Proven by a completed assessment.' : 'Checked by its scanner; not yet proven by a completed assessment.', ready: true };
    }
    return { label: 'Awaiting first report', tone: 'neutral', detail: customerText(layers.find((l) => l.state === 'unknown')?.detail) || 'Its scanner has not reported yet.', ready: false };
}

/** The capability rows, shared by the readiness summary and the capabilities table. */
export function useCapabilities() {
    const { orgId } = useSession();
    return useResource(useCallback(() => vlmApi.engines(orgId), [orgId]));
}

export function CapabilityPanel() {
    const m = useCapabilities();
    return (
        <Loaded title="Assessment capabilities" hint={m.data ? `Checked ${fmt(m.data.generated_at)}` : 'What the platform can do for your organization'} data={m.data} error={m.error} reload={m.reload} testid="vlm-engines">
            {(d) => (
                <>
                    {d.note && <p className="text-xs text-foreground-muted mb-2">{customerText(d.note)}</p>}
                    <DataTable rows={d.items} rowKey={(e) => e.engine} columns={[
                        { key: 'c', header: 'Capability', render: (e) => { const c = capability(e.engine);
                            return <span className="font-semibold">{c.name}<span className="block text-[11px] font-normal text-foreground-muted max-w-md">{c.purpose || customerText(e.role)}</span></span>; } },
                        { key: 's', header: 'Status', render: (e) => { const r = readiness(e);
                            return <span title={r.detail}><StatusPill tone={r.tone} label={r.label} /><span className="block text-[11px] text-foreground-muted max-w-xs">{r.detail}</span></span>; } },
                    ]} />
                </>
            )}
        </Loaded>
    );
}

export function DiscoveredHosts() {
    const { orgId } = useSession();
    const [decision, setDecision] = useState('');
    const list = useResource(useCallback(() => vlmApi.discovered(orgId, decision || undefined), [orgId, decision]));
    return (
        <Loaded title="Discovered hosts" hint="Discovery never grants authorization: a host becomes an asset only inside an approved scope" data={list.data} error={list.error} reload={list.reload} testid="vlm-discovered"
            action={<select aria-label="Decision" className="bg-card border border-border rounded-lg px-2 py-1 text-xs" value={decision} onChange={(e) => setDecision(e.target.value)}>
                <option value="">Every decision</option><option value="registered">Registered</option><option value="pending_authorization">Pending authorization</option>
                <option value="protected_network">Protected network</option><option value="shared_address">Shared address</option></select>}>
            {(d) => (
                <DataTable rows={d.items} rowKey={(h) => h.id} empty="No discovery has reported a host yet." columns={[
                    { key: 'h', header: 'Host', render: (h) => <span className="font-mono text-xs">{h.host}<span className="block text-foreground-muted">{h.addresses.join(', ')}</span></span> },
                    { key: 's', header: 'Found by', render: (h) => <span className="text-xs">{capability(h.source).name}</span> },
                    { key: 'd', header: 'Decision', render: (h) => <span className="text-xs"><StateTag state={h.decision === 'registered' ? 'ok' : 'pending'} label={h.decision.replace(/_/g, ' ')} /><span className="block text-foreground-muted">{customerText(h.reason)}</span></span> },
                    { key: 'l', header: 'Last seen', render: (h) => <span className="text-xs">{fmt(h.last_seen_at)}</span> },
                ]} />
            )}
        </Loaded>
    );
}

// Kept for any caller that still imports the earlier name.
export const EngineMatrix = CapabilityPanel;
