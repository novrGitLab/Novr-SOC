'use client';

import { useCallback, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { Notice, PageHeader, SeverityBadge, Tag, btn, type Msg } from '@/components/features/vms/kit';
import { protectionApi } from '../protection/api';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Field, Loaded, TextInput, errorText, fmt } from '@/foundation/ui/pilot';
import { inputCls } from '@/foundation/ui/sources';
import { useResource } from '@/foundation/ui/useResource';
import { useRouter } from 'next/navigation';
import { request } from '@/foundation/api/client';
import { useAction } from '@/foundation/ui/module';
import { BrandAudit } from './BrandAudit';

const TYPES = ['domain', 'brand_name', 'executive', 'social_account', 'mobile_app', 'code_repository_term'] as const;

export default function BrandPage() {
    const { orgId, can } = useSession();
    const router = useRouter();
    const act = useAction();
    const subjects = useResource(useCallback(() => protectionApi.subjects(orgId), [orgId]));
    const findings = useResource(useCallback(() => protectionApi.findings(orgId), [orgId]));
    const runs = useResource(useCallback(() => protectionApi.runs(orgId), [orgId]));
    const [form, setForm] = useState({ type: 'domain' as (typeof TYPES)[number], value: '', consent: '', watchlist: '' });
    const [msg, setMsg] = useState<Msg>(null);
    const [classifying, setClassifying] = useState<{ id: string; cls: 'confirmed_impersonation' | 'not_impersonation'; note: string } | null>(null);
    async function add() {
        setMsg(null);
        try { await protectionApi.addSubject(orgId, { type: form.type, value: form.value.trim(), consent_reference: form.consent.trim() || null, watchlist: form.watchlist.trim(), platform: '', notes: '' }); subjects.reload(); }
        catch (e) { setMsg({ ok: false, text: errorText(e) }); }
    }
    async function run(id: string) {
        setMsg(null);
        try {
            const r = await protectionApi.runMonitoring(orgId, id);
            setMsg({ ok: r.outcome === 'completed', text: r.outcome === 'completed' ? `Run completed: ${r.new_findings} new lead(s).`
                : `Run ${r.outcome?.replace(/_/g, ' ')}: ${r.source_results.map((x) => `${String(x.source)} ${String(x.outcome).replace(/_/g, ' ')}${x.detail ? ` (${String(x.detail)})` : ''}`).join('; ') || 'nothing was checked'}. This is not an all-clear.` });
            findings.reload(); runs.reload();
        } catch (e) { setMsg({ ok: false, text: errorText(e) }); }
    }
    async function setStatus(id: string, status: 'active' | 'paused' | 'retired') {
        try { await protectionApi.updateSubject(orgId, id, { status, take_ownership: false }); subjects.reload(); } catch (e) { setMsg({ ok: false, text: errorText(e) }); }
    }
    async function classify() {
        if (!classifying) return;
        try { await protectionApi.classify(orgId, classifying.id, classifying.cls, classifying.note.trim()); setClassifying(null); findings.reload(); }
        catch (e) { setMsg({ ok: false, text: errorText(e) }); }
    }
    async function triage(id: string, status: 'triaged' | 'actioned' | 'dismissed') {
        try { await protectionApi.triage(orgId, id, status); findings.reload(); } catch (e) { setMsg({ ok: false, text: errorText(e) }); }
    }
    return (
        <>
            {act.notice}
            <PageHeader title="Brand protection" icon={ShieldCheck} description="Brands NovrSOC watches for your organization: lookalike domains (registration checked through RDAP), certificates issued for names containing your brand (certificate transparency), with an explainable risk per finding. Results come only from configured sources; executive subjects need a consent reference." />
            <BrandAudit />
            <Notice msg={msg} />
            <Loaded title="Watch subjects" data={subjects.data} error={subjects.error}>
                {(d) => (
                    <>
                        <DataTable testid="brand-subjects" rows={d.items} rowKey={(s) => s.id} empty="No watch subject." columns={[
                            { key: 't', header: 'Type', render: (s) => <Tag>{s.type}</Tag> },
                            { key: 'v', header: 'Value', render: (s) => <span className="font-mono">{s.value}</span> },
                            { key: 'o', header: 'Owner', className: 'hidden md:table-cell', render: (s) => <span className="text-xs break-all">{s.owner_label || '—'}{s.watchlist && <span className="block text-foreground-muted">{s.watchlist}</span>}</span> },
                            { key: 'l', header: 'Lifecycle', render: (s) => <Tag>{s.status}</Tag> },
                            { key: 'r', header: '', render: (s) => can('protection:manage') ? <span className="flex flex-wrap gap-1">
                                {s.status === 'active' && <button className={btn('secondary')} onClick={() => void run(s.id)} data-testid="brand-run">Run monitoring</button>}
                                {s.status === 'active' && <button className={btn('ghost')} onClick={() => void setStatus(s.id, 'paused')}>Pause</button>}
                                {s.status === 'paused' && <button className={btn('ghost')} onClick={() => void setStatus(s.id, 'active')}>Resume</button>}
                                {s.status !== 'retired' && <button className={btn('ghost')} onClick={() => void setStatus(s.id, 'retired')}>Retire</button>}</span> : null },
                        ]} />
                        {can('protection:manage') && (
                            <div className="mt-3 flex flex-wrap items-end gap-2">
                                <Field label="Type"><select className={inputCls} value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value as (typeof TYPES)[number] })}>{TYPES.map((t) => <option key={t}>{t}</option>)}</select></Field>
                                <Field label="Value"><TextInput value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} /></Field>
                                <Field label="Watchlist (optional)"><TextInput value={form.watchlist} onChange={(e) => setForm({ ...form, watchlist: e.target.value })} /></Field>
                                {form.type === 'executive' && <Field label="Consent reference (NDPA)"><TextInput value={form.consent} onChange={(e) => setForm({ ...form, consent: e.target.value })} /></Field>}
                                <button className={btn('primary')} disabled={form.value.trim().length < 2} onClick={() => void add()}>Add subject</button>
                            </div>
                        )}
                    </>
                )}
            </Loaded>
            <Loaded title="Findings" data={findings.data} error={findings.error}>
                {(d) => <DataTable testid="brand-findings" rows={d.items} rowKey={(f) => f.id} empty="No findings." columns={[
                    { key: 's', header: 'Severity', render: (f) => <SeverityBadge severity={f.severity} /> },
                    { key: 'v', header: 'Lookalike', render: (f) => <span><span className="font-mono">{f.value}</span><span className="block text-[11px] text-foreground-muted">{f.summary} · {f.source}</span></span> },
                    { key: 'cl', header: 'Assessment', render: (f) => <span className="text-xs">{f.classification === 'lead' ? 'Lead (similar name, not confirmed)'
                        : f.classification === 'confirmed_impersonation' ? 'Confirmed impersonation' : 'Not impersonation'}
                        {f.classification_note && <span className="block text-foreground-muted break-words max-w-xs">{f.classification_note}</span>}</span> },
                    { key: 'st', header: 'Status', render: (f) => <Tag>{f.status}</Tag> },
                    { key: 'a', header: '', render: (f) => <span className="flex flex-wrap gap-1">
                        {can('protection:manage') && f.status === 'new' && <>
                            <button className={btn('ghost')} onClick={() => void triage(f.id, 'actioned')}>Takedown requested</button>
                            <button className={btn('ghost')} onClick={() => void triage(f.id, 'dismissed')}>Dismiss</button></>}
                        {can('protection:manage') && f.classification === 'lead' && <>
                            <button className={btn('ghost')} onClick={() => setClassifying({ id: f.id, cls: 'confirmed_impersonation', note: '' })}>Confirm impersonation</button>
                            <button className={btn('ghost')} onClick={() => setClassifying({ id: f.id, cls: 'not_impersonation', note: '' })}>Not impersonation</button></>}
                        {can('cases:write') && <button className={btn('ghost')} onClick={() => void act.run(() => request<{ case_id: string }>(`/api/v1/protection/brand/findings/${encodeURIComponent(f.id)}/case`, { method: 'POST', orgId }), 'Case opened (or the existing one linked).').then((r) => r && router.push(`/app/cases/${r.case_id}`))}>Open case</button>}
                        {can('intel:manage') && <button className={btn('ghost')} onClick={() => void act.run(() => request<{ imported: number }>(`/api/v1/protection/brand/findings/${encodeURIComponent(f.id)}/indicator`, { method: 'POST', orgId }), (r) => (r.imported ? 'Added to Threat Insights: alerts will be matched against it.' : 'Already in Threat Insights.'))}>Add to Threat Insights</button>}
                    </span> },
                ]} />}
            </Loaded>
            {classifying && (
                <div className="border border-border rounded-lg p-3 grid gap-2 max-w-xl" data-testid="brand-classify">
                    <p className="text-sm font-semibold">{classifying.cls === 'confirmed_impersonation' ? 'Confirm impersonation' : 'Not impersonation'}: record the evidence you relied on</p>
                    <textarea className={`${inputCls} h-20 text-sm`} value={classifying.note} aria-label="Evidence note" onChange={(e) => setClassifying({ ...classifying, note: e.target.value })} />
                    <div className="flex gap-2"><button className={btn('primary')} disabled={classifying.note.trim().length < 3} onClick={() => void classify()}>Save assessment</button>
                        <button className={btn('ghost')} onClick={() => setClassifying(null)}>Cancel</button></div>
                </div>
            )}
            <Loaded title="Monitoring runs" data={runs.data} error={runs.error}>
                {(d) => <DataTable rows={d.items} rowKey={(r) => r.id} empty="No run yet." columns={[
                    { key: 'w', header: 'When', render: (r) => <span className="text-xs">{fmt(r.started_at)}</span> },
                    { key: 'o', header: 'Outcome', render: (r) => <Tag>{r.outcome ?? 'running'}</Tag> },
                    { key: 'n', header: 'New leads', render: (r) => r.new_findings },
                    { key: 'src', header: 'Sources', className: 'hidden md:table-cell', render: (r) => <span className="text-[11px] break-words">{r.source_results.map((x) => `${String(x.source)}: ${String(x.outcome).replace(/_/g, ' ')}`).join(' · ') || '—'}</span> },
                ]} />}
            </Loaded>
        </>
    );
}
