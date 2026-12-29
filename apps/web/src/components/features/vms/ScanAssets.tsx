'use client';

// Start a vulnerability assessment of one or many inventory assets (the organization's scanning agreement is the authorization; the
// platform still refuses protected, unreachable and already-queued targets and says why).
import { useState } from 'react';
import { ScanSearch } from 'lucide-react';
import { btn } from '@/components/features/vms/kit';
import { vmsxApi } from '@/foundation/api/modules';
import { useAction } from '@/foundation/ui/module';

export function ScanAssets({ orgId, assetIds, label, onDone }: { orgId: string | null; assetIds: string[]; label?: string; onDone?: () => void }) {
    const act = useAction();
    const [profile, setProfile] = useState<'standard' | 'full'>('standard');
    const go = () => act.run(
        () => vmsxApi.createAssessment(orgId, { idempotency_key: `ui-${crypto.randomUUID()}`, asset_ids: assetIds, targets: [], profile }),
        (x) => `${x.scans.length} assessment(s) queued${x.refused.length ? `; ${x.refused.length} refused: ${x.refused.slice(0, 3).map((f) => `${f.target} (${f.reason})`).join('; ')}` : ''}.`,
    ).then((r) => { if (r) onDone?.(); });
    return (
        <span className="inline-flex flex-wrap items-center gap-2" data-testid="scan-assets">
            <select aria-label="Assessment depth" className="rounded-md border border-border bg-card px-2 py-1 text-xs" value={profile} onChange={(e) => setProfile(e.target.value as 'standard' | 'full')}>
                <option value="standard">Standard</option><option value="full">Full</option>
            </select>
            <button className={btn('primary', 'md')} disabled={act.busy || assetIds.length === 0} onClick={() => void go()} data-testid="scan-assets-go">
                <ScanSearch className="w-3.5 h-3.5" aria-hidden />{label ?? `Scan ${assetIds.length} asset${assetIds.length === 1 ? '' : 's'}`}
            </button>
            {act.notice}
        </span>
    );
}
