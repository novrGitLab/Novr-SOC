'use client';

import { useState } from 'react';
import { Link2 } from 'lucide-react';
import { btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Field, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { useCallback } from 'react';
import { ctiApi } from '../../api';
import { IndicatorListPage } from '../../_ui/lists';

/** Submissions go to this organization's private queue. The URL is never visited; query values are replaced before it is stored. */
function Submissions() {
    const { orgId, can } = useSession();
    const [url, setUrl] = useState('');
    const [note, setNote] = useState('');
    const [version, setVersion] = useState(0);
    const res = useResource(useCallback(() => (version >= 0 ? ctiApi.phSubmissions(orgId, { limit: 25 }) : Promise.reject(new Error('unreachable'))), [orgId, version]));
    const act = useAction();
    return (
        <Loaded title="Your submissions (private)" hint="Never visited. Sensitive query values are redacted." data={res.data} error={res.error} reload={res.reload} testid="cti-submissions">
            {(d) => (
                <div className="space-y-3">
                    {can('intel:manage') && (
                        <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); void act.run(() => ctiApi.submitPhish(orgId, url, note), 'Submitted for review. The address was not visited.').then((r) => { if (r) { setUrl(''); setNote(''); setVersion((v) => v + 1); } }); }}>
                            <Field label="Suspicious URL"><TextInput value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://" required maxLength={2000} /></Field>
                            <Field label="Note"><TextInput value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} /></Field>
                            <button className={btn('primary')} type="submit" disabled={act.busy || url.trim().length < 8}>Submit for review</button>
                        </form>
                    )}
                    {act.notice}
                    <DataTable rows={d.items} rowKey={(s) => s.id} caption="Submissions" empty="Nothing submitted yet." columns={[
                        { key: 'u', header: 'URL (redacted)', render: (s) => <span className="font-mono text-xs break-all">{s.url}</span> },
                        { key: 's', header: 'State', render: (s) => <StatusPill tone={s.state === 'queued' ? 'warning' : s.state === 'confirmed_phishing' ? 'critical' : 'good'} label={s.state.replace(/_/g, ' ')} /> },
                        { key: 'b', header: 'Submitted by', render: (s) => <span className="text-xs">{s.submitted_by}</span> },
                        { key: 'c', header: 'When', render: (s) => <span className="text-xs">{fmt(s.created_at)}</span> },
                    ]} />
                </div>
            )}
        </Loaded>
    );
}

export default function Page() {
    return (
        <>
            <IndicatorListPage title="Phishing URLs" icon={Link2} testid="cti-ph-urls" empty="No phishing URLs yet."
                description="URLs reported for phishing, shown as data and never fetched or opened. Enabled, permitted and display-cleared sources only." load={(o, q) => ctiApi.phUrls(o, q)} />
            <Card><SectionTitle title="Report a suspicious URL" hint="Goes to your organization's private review queue" /><div className="mt-3"><Submissions /></div></Card>
        </>
    );
}
