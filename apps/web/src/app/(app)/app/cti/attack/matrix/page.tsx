'use client';

import { useCallback, useState } from 'react';
import Link from 'next/link';
import { Grid3x3 } from 'lucide-react';
import { PageHeader } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { Loaded, fmt } from '@/foundation/ui/pilot';
import { selectCls } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { ctiApi } from '../../api';

export default function MatrixPage() {
    const { orgId } = useSession();
    const [domain, setDomain] = useState('enterprise');
    const res = useResource(useCallback(() => ctiApi.matrix(orgId, domain), [orgId, domain]));
    return (
        <>
            <PageHeader title="Matrix" icon={Grid3x3} description="Tactics and techniques of the active release. Revoked techniques are hidden; deprecated ones are flagged." />
            <label className="text-xs text-foreground-muted flex flex-col gap-1 w-48">Domain
                <select className={selectCls} value={domain} onChange={(e) => setDomain(e.target.value)} aria-label="Domain">
                    <option value="enterprise">Enterprise</option><option value="mobile">Mobile</option><option value="ics">ICS</option>
                </select>
            </label>
            <Loaded title={`ATT&CK ${domain}`} hint={res.data ? `release ${res.data.release ?? 'none'} · as of ${fmt(res.data.as_of)}` : undefined} data={res.data} error={res.error} reload={res.reload} testid="cti-matrix">
                {(d) => d.tactics.length === 0 ? <p className="text-sm">No ATT&CK release is loaded yet. It appears once the source is enabled and cleared.</p> : (
                    <>
                        <div className="overflow-x-auto"><div className="flex gap-3 min-w-max">
                            {d.tactics.map((t) => (
                                <section key={t.id} aria-label={t.name} className="w-56 shrink-0">
                                    <h3 className="text-xs font-bold uppercase tracking-wide mb-2">{t.name}</h3>
                                    <ul className="space-y-1">{t.techniques.map((x) => (
                                        <li key={x.id} className="rounded border border-border px-2 py-1 text-xs">
                                            <Link href={`/app/cti/entity/${x.id}`} className="text-purple font-semibold">{x.code}</Link> {x.name}
                                            {x.subtechniques > 0 && <span className="ml-1 text-foreground-muted">({x.subtechniques})</span>}
                                            {x.status !== 'active' && <StatusPill tone="warning" label={x.status} />}
                                        </li>))}</ul>
                                </section>))}
                        </div></div>
                        {(d.attribution ?? []).map((a) => <p key={a} className="mt-3 text-xs text-foreground-muted">{a}</p>)}
                    </>
                )}
            </Loaded>
        </>
    );
}
