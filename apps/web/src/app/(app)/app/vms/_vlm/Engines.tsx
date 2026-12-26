'use client';

// Policies and engines: for each engine, five separately verified layers. A layer nobody has reported shows as unknown, never as ok.
import { useCallback, useState } from 'react';
import { Tag } from '@/components/features/vms/kit';
import { StatusPill, type Tone } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { vlmApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { StateTag } from '@/foundation/ui/module';
import { DataTable, Loaded, fmt } from '@/foundation/ui/pilot';
import { useResource } from '@/foundation/ui/useResource';

const TONE: Record<Schemas['EngineLayer']['state'], Tone> = { ok: 'good', degraded: 'warning', fail: 'critical', unknown: 'neutral', not_applicable: 'neutral' };
const LAYERS = [['installed', 'Installed'], ['reachable', 'Reachable'], ['authenticated', 'Authenticated'], ['functional', 'Functional'], ['end_to_end', 'End to end']] as const;

export function EngineMatrix() {
    const { orgId } = useSession();
    const m = useResource(useCallback(() => vlmApi.engines(orgId), [orgId]));
    return (
        <Loaded title="Engines" hint={m.data ? `Checked ${fmt(m.data.generated_at)}` : undefined} data={m.data} error={m.error} reload={m.reload} testid="vlm-engines">
            {(d) => (
                <>
                    {d.note && <p className="text-xs text-foreground-muted mb-2">{d.note}</p>}
                    <DataTable rows={d.items} rowKey={(e) => e.engine} columns={[
                        { key: 'e', header: 'Engine', render: (e) => <span className="font-semibold">{e.engine}<span className="block text-[11px] font-normal text-foreground-muted">{e.role}{e.version && ` · ${e.version}`}</span></span> },
                        { key: 'en', header: 'Enabled', render: (e) => <Tag strong={e.enabled}>{e.enabled ? 'on' : 'off'}</Tag> },
                        ...LAYERS.map(([k, label]) => ({ key: k, header: label, render: (e: Schemas['EngineRow']) => {
                            const l = e[k];
                            return <span title={l.detail}><StatusPill tone={TONE[l.state]} label={l.state.replace(/_/g, ' ')} /><span className="block text-[10px] text-foreground-muted max-w-40 truncate">{l.detail}</span></span>;
                        } })),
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
                <DataTable rows={d.items} rowKey={(h) => h.id} empty="No discovery engine has reported a host." columns={[
                    { key: 'h', header: 'Host', render: (h) => <span className="font-mono text-xs">{h.host}<span className="block text-foreground-muted">{h.addresses.join(', ')}</span></span> },
                    { key: 's', header: 'Source', render: (h) => <Tag>{h.source}</Tag> },
                    { key: 'd', header: 'Decision', render: (h) => <span className="text-xs"><StateTag state={h.decision === 'registered' ? 'ok' : 'pending'} label={h.decision.replace(/_/g, ' ')} /><span className="block text-foreground-muted">{h.reason}</span></span> },
                    { key: 'l', header: 'Last seen', render: (h) => <span className="text-xs">{fmt(h.last_seen_at)}</span> },
                ]} />
            )}
        </Loaded>
    );
}
