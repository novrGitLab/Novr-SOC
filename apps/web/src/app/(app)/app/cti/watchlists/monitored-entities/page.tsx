'use client';

import { useCallback, useState } from 'react';
import { Eye } from 'lucide-react';
import { PageHeader, btn } from '@/components/features/vms/kit';
import { StatusPill } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Field, Loaded, TextInput } from '@/foundation/ui/pilot';
import { selectCls, useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';
import { ctiApi } from '../../api';

export default function MonitoredEntitiesPage() {
    const { orgId } = useSession();
    const [version, setVersion] = useState(0);
    const [type, setType] = useState('cve');
    const [id, setId] = useState('');
    const act = useAction();
    const res = useResource(useCallback(() => (version >= 0 ? ctiApi.watches(orgId) : Promise.reject(new Error('unreachable'))), [orgId, version]));
    const bump = () => setVersion((v) => v + 1);
    return (
        <>
            <PageHeader title="Monitored entities" icon={Eye} description="Your personal watches. You are notified in the app when a followed CVE, vendor or product changes. Nothing is emailed, blocked or scanned." />
            <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); void act.run(() => ctiApi.createWatch(orgId, type, id), 'Now following.').then((r) => { if (r) { setId(''); bump(); } }); }}>
                <Field label="Follow"><select className={selectCls} value={type} onChange={(e) => setType(e.target.value)} aria-label="Type"><option value="cve">CVE</option><option value="vendor">Vendor</option><option value="product">Product (vendor/product)</option></select></Field>
                <Field label="Name"><TextInput value={id} onChange={(e) => setId(e.target.value)} placeholder={type === 'cve' ? 'CVE-2026-0001' : type === 'vendor' ? 'acme' : 'acme/widget'} required maxLength={300} /></Field>
                <button className={btn('primary')} type="submit" disabled={act.busy || !id.trim()}>Follow</button>
            </form>
            {act.notice}
            <Loaded title="Watches" data={res.data} error={res.error} reload={res.reload} testid="cti-watches">
                {(d) => (
                    <DataTable rows={d.items} rowKey={(w) => w.id} caption="Watches" empty="You are not following anything yet." columns={[
                        { key: 'e', header: 'Entity', render: (w) => <span><span className="text-xs">{w.entity_type}</span> <span className="font-semibold">{w.entity_id}</span></span> },
                        { key: 'v', header: 'Events', render: (w) => <span className="text-xs">{w.events.join(', ')}</span> },
                        { key: 'f', header: 'Delivery', render: (w) => <span className="text-xs">{w.frequency}</span> },
                        { key: 's', header: 'State', render: (w) => <StatusPill tone={w.paused ? 'neutral' : 'good'} label={w.paused ? 'Paused' : 'Active'} /> },
                        { key: 'x', header: '', render: (w) => (
                            <span className="flex gap-1">
                                <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => ctiApi.updateWatch(orgId, w.id, { paused: !w.paused })).then(bump)}>{w.paused ? 'Resume' : 'Pause'}</button>
                                <button className={btn('secondary')} disabled={act.busy} onClick={() => void act.run(() => ctiApi.deleteWatch(orgId, w.id), 'Removed.').then(bump)}>Remove</button>
                            </span>) },
                    ]} />
                )}
            </Loaded>
        </>
    );
}
