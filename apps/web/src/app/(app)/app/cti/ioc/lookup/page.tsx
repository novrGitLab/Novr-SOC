'use client';

import { useState } from 'react';
import { Search } from 'lucide-react';
import { PageHeader, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, fmt } from '@/foundation/ui/pilot';
import { useAction } from '@/foundation/ui/module';
import { selectCls } from '@/foundation/ui/module';
import { ctiApi } from '../../api';

const TONE = { listed_current: 'critical', listed_context_only: 'warning', unknown: 'neutral', invalid: 'neutral' } as const;
const LABEL = { listed_current: 'Listed (current)', listed_context_only: 'Listed (context only)', unknown: 'Not listed', invalid: 'Invalid' } as const;

export default function LookupPage() {
    const { orgId } = useSession();
    const [text, setText] = useState('');
    const [out, setOut] = useState<Schemas['LookupResponse'] | null>(null);
    const act = useAction();
    const values = text.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
    void selectCls;
    return (
        <>
            <PageHeader title="Lookup" icon={Search} description="Paste up to 500 IP addresses, domains, hashes or URLs, one per line. Each gets exactly one result. A value that is not listed is never reported as safe." />
            <Card>
                <SectionTitle title="Values" hint={`${values.length} / 500`} />
                <form className="mt-3 space-y-2" onSubmit={(e) => { e.preventDefault(); void act.run(() => ctiApi.lookup(orgId, values)).then((r) => r && setOut(r)); }}>
                    <textarea className="w-full min-h-32 rounded border border-border bg-surface p-2 font-mono text-xs" aria-label="Values to look up" value={text} onChange={(e) => setText(e.target.value)} />
                    <button className={btn('primary')} type="submit" disabled={act.busy || values.length === 0 || values.length > 500}>Look up</button>
                </form>
                {act.notice}
            </Card>
            {out && (
                <Card data-testid="cti-lookup-results">
                    <SectionTitle title="Results" hint={`as of ${fmt(out.as_of)}`} />
                    <div className="mt-3">
                        <DataTable rows={out.items} rowKey={(r, ) => r.input + r.normalized} caption="Lookup results" columns={[
                            { key: 'i', header: 'Input', render: (r) => <span className="font-mono text-xs break-all">{r.input}</span> },
                            { key: 'v', header: 'Result', render: (r) => <StatusPill tone={TONE[r.verdict]} label={LABEL[r.verdict]} /> },
                            { key: 't', header: 'Type', render: (r) => <span className="text-xs">{r.type ?? '—'}</span> },
                            { key: 'e', header: 'Explanation', render: (r) => <span className="text-xs">{r.explanation}</span> },
                            { key: 's', header: 'Sources', render: (r) => <span className="text-xs">{(r.sources ?? []).join(', ') || '—'}</span> },
                            { key: 'o', header: 'Last observed', render: (r) => <span className="text-xs">{r.last_observed ? fmt(r.last_observed) : '—'}</span> },
                        ]} />
                    </div>
                </Card>
            )}
        </>
    );
}
