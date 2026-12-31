'use client';

import { useState } from 'react';
import { Crosshair } from 'lucide-react';
import { Drawer, btn } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { useSession } from '@/foundation/session/SessionProvider';
import { Field, TextInput, fmt } from '@/foundation/ui/pilot';
import { useAction } from '@/foundation/ui/module';
import { ctiApi } from '../../api';
import { ListShell } from '../../_ui/ListShell';
import { PriorityWithRule } from '../../_ui/Priority';

type Match = Schemas['ThreatMatchView'];

function Dismiss({ m, onClose, onSaved }: { m: Match; onClose: () => void; onSaved: () => void }) {
    const { orgId } = useSession();
    const [reason, setReason] = useState('');
    const act = useAction();
    return (
        <Drawer open onClose={onClose} title={`Dismiss ${m.indicator_value}`}>
            <div className="space-y-3">
                <Field label="Reason (required)"><TextInput value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} /></Field>
                {act.notice}
                <button className={btn('primary')} disabled={act.busy || !reason.trim()} onClick={() => void act.run(() => ctiApi.updateThreatMatch(orgId, m.id, 'dismissed', reason), 'Dismissed.').then((r) => { if (r) { onSaved(); onClose(); } })}>Dismiss</button>
            </div>
        </Drawer>
    );
}

export default function ThreatMatchesPage() {
    const { orgId, can } = useSession();
    const [version, setVersion] = useState(0);
    const [dismiss, setDismiss] = useState<Match | null>(null);
    const act = useAction();
    return (
        <>
            {act.notice}
            <ListShell<Match, Schemas['ThreatMatchList']> title="Threat matches" icon={Crosshair} testid="cti-threat-matches" noSearch version={version}
                description="Events from your own telemetry that exactly match a current indicator. Context-only and unknown values never create a match. Nothing is blocked or scanned automatically."
                load={(o, q) => ctiApi.threatMatches(o, q)} rowKey={(m) => m.id} empty="No matches. Matches appear when your event feed contains a value that is currently listed."
                columns={[
                    { key: 'i', header: 'Indicator', render: (m) => <span className="font-mono text-xs break-all">{m.indicator_type}: {m.indicator_value}</span> },
                    { key: 'e', header: 'Event', render: (m) => <span className="text-xs">{m.event_ref} {m.asset_ref && `on ${m.asset_ref}`}<br />{fmt(m.observed_at)}</span> },
                    { key: 'f', header: 'Freshness', render: (m) => <StatusPill tone={m.freshness === 'current' ? 'critical' : 'neutral'} label={m.freshness} /> },
                    { key: 'p', header: 'Priority', render: (m) => <PriorityWithRule priority={m.priority} rule={m.priority_rule} /> },
                    { key: 's', header: 'State', render: (m) => <span className="text-xs">{m.state}{m.reason ? ` — ${m.reason}` : ''}</span> },
                    { key: 'x', header: '', render: (m) => (can('intel:manage') && m.state === 'open' ? (
                        <span className="flex gap-1">
                            <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => ctiApi.updateThreatMatch(orgId, m.id, 'investigating'), 'Marked as investigating.').then(() => setVersion((v) => v + 1))}>Investigate</button>
                            <button className={btn('secondary')} onClick={() => setDismiss(m)}>Dismiss</button>
                        </span>) : null) },
                ]} />
            {dismiss && <Dismiss m={dismiss} onClose={() => setDismiss(null)} onSaved={() => setVersion((v) => v + 1)} />}
        </>
    );
}
