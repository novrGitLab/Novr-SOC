'use client';

import { useState } from 'react';
import Link from 'next/link';
import { ShieldAlert } from 'lucide-react';
import { Drawer, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { useSession } from '@/foundation/session/SessionProvider';
import { Field, TextInput, fmt } from '@/foundation/ui/pilot';
import { selectCls, useAction } from '@/foundation/ui/module';
import { ctiApi } from '../../api';
import { ListShell } from '../../_ui/ListShell';
import { PriorityWithRule } from '../../_ui/Priority';

type Finding = Schemas['FindingView'];
const STATUSES = ['open', 'triage', 'in_progress', 'pending_verification', 'resolved', 'false_positive', 'accepted_risk'];

function CaseDrawer({ f, onClose, onSaved }: { f: Finding; onClose: () => void; onSaved: () => void }) {
    const { orgId } = useSession();
    const act = useAction();
    const [status, setStatus] = useState(f.status);
    const [owner, setOwner] = useState(f.owner_label);
    const [reason, setReason] = useState('');
    const [verification, setVerification] = useState('');
    const [until, setUntil] = useState('');
    const save = () => {
        const body: Record<string, unknown> = { owner_label: owner };
        if (status !== f.status) body.status = status;
        if (reason) body.reason = reason;
        if (verification) body.verification_ref = verification;
        if (until) body.accepted_until = new Date(until).toISOString();
        void act.run(() => ctiApi.updateFinding(orgId, f.id, f.revision, body), 'Saved.').then((r) => { if (r) { onSaved(); onClose(); } });
    };
    return (
        <Drawer open onClose={onClose} title={`${f.cve_id} on ${f.asset_ref}`} subtitle={`Revision ${f.revision}`}>
            <div className="space-y-3">
                <PriorityWithRule priority={f.priority} rule={f.priority_rule} />
                <Field label="Status"><select className={selectCls} value={status} onChange={(e) => setStatus(e.target.value as Finding['status'])} aria-label="Status">{STATUSES.map((s) => <option key={s} value={s}>{s.replace(/_/g, ' ')}</option>)}</select></Field>
                <Field label="Owner"><TextInput value={owner} onChange={(e) => setOwner(e.target.value)} maxLength={200} /></Field>
                {status === 'false_positive' && <Field label="Reason (required)"><TextInput value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} /></Field>}
                {status === 'accepted_risk' && <Field label="Accepted until (required)"><TextInput type="datetime-local" value={until} onChange={(e) => setUntil(e.target.value)} /></Field>}
                {status === 'resolved' && <Field label="Verification (a clear recheck or a documented check)"><TextInput value={verification} onChange={(e) => setVerification(e.target.value)} maxLength={500} /></Field>}
                <p className="text-xs text-foreground-muted">A failed scan never closes a finding. If someone else changed this case first, reload and try again.</p>
                {act.notice}
                <button className={btn('primary')} onClick={save} disabled={act.busy}>Save</button>
            </div>
        </Drawer>
    );
}

function ImportPanel({ onDone }: { onDone: () => void }) {
    const { orgId, can } = useSession();
    const [content, setContent] = useState('');
    const [batch, setBatch] = useState(() => `ui-${Date.now()}`);
    const [preview, setPreview] = useState<Schemas['ImportResult'] | null>(null);
    const act = useAction();
    if (!can('intel:manage')) return null;
    return (
        <Card>
            <SectionTitle title="Import findings" hint="Columns: asset_ref, finding_ref, cve_id, observed_at, status (open, fixed or failed). Validate first." />
            <div className="mt-3 space-y-2">
                <textarea className="w-full min-h-24 rounded border border-border bg-surface p-2 font-mono text-xs" aria-label="CSV content" value={content} onChange={(e) => { setContent(e.target.value); setPreview(null); }} />
                <div className="flex gap-2">
                    <button className={btn('secondary')} disabled={act.busy || !content.trim()} onClick={() => void act.run(() => ctiApi.importCsv(orgId, batch, content, true)).then((r) => r && setPreview(r))}>Validate</button>
                    <button className={btn('primary')} disabled={act.busy || !preview || preview.rejected > 0} onClick={() => void act.run(() => ctiApi.importCsv(orgId, batch, content, false), (r) => `Imported ${r.accepted} row(s).`).then((r) => { if (r) { setContent(''); setPreview(null); setBatch(`ui-${Date.now()}`); onDone(); } })}>Import</button>
                </div>
                {preview && <p className="text-xs" role="status">{preview.accepted} valid, {preview.rejected} invalid{(preview.rejected_rows ?? []).slice(0, 5).map((x) => ` · line ${x.line}: ${x.reason}`).join('')}. {preview.rejected > 0 ? 'Fix the file; nothing is imported while any row is invalid.' : ''}</p>}
                {act.notice}
            </div>
        </Card>
    );
}

export default function AssetMatchesPage() {
    const { can } = useSession();
    const [version, setVersion] = useState(0);
    const [open, setOpen] = useState<Finding | null>(null);
    return (
        <>
            <ListShell<Finding, Schemas['FindingList']> title="Asset matches" icon={ShieldAlert} testid="cti-asset-matches" version={version} searchLabel="Search asset matches"
                description="Confirmed findings on your own assets from completed assessments or your imports, joined to public intelligence. Public records alone never create a finding."
                load={(o, q) => ctiApi.assetMatches(o, q)} rowKey={(f) => f.id} empty="No findings yet. Connect an assessment source or import findings."
                columns={[
                    { key: 'a', header: 'Asset', render: (f) => <span className="font-semibold">{f.asset_ref}</span> },
                    { key: 'c', header: 'CVE', render: (f) => <Link href={`/app/cti/vulnerabilities/all-cves/${f.cve_id}`} className="font-mono text-purple">{f.cve_id}</Link> },
                    { key: 'p', header: 'Priority', render: (f) => <PriorityWithRule priority={f.priority} rule={f.priority_rule} /> },
                    { key: 's', header: 'Status', render: (f) => <StatusPill tone={f.status === 'resolved' ? 'good' : f.status === 'open' ? 'warning' : 'neutral'} label={f.status.replace(/_/g, ' ')} /> },
                    { key: 'o', header: 'Owner', render: (f) => <span className="text-xs">{f.owner_label || '—'}</span> },
                    { key: 'e', header: 'Evidence', render: (f) => <span className="text-xs">{f.evidence_sources.join(', ')} · last {fmt(f.last_observed_at)}</span> },
                    { key: 'x', header: '', render: (f) => (can('intel:manage') ? <button className={btn('secondary')} onClick={() => setOpen(f)}>Update</button> : null) },
                ]} />
            <ImportPanel onDone={() => setVersion((v) => v + 1)} />
            {open && <CaseDrawer f={open} onClose={() => setOpen(null)} onSaved={() => setVersion((v) => v + 1)} />}
        </>
    );
}
