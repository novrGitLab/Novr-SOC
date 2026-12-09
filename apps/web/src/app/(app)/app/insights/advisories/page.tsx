'use client';

// Threat advisories: recorded from a cited publication or derived from a STIX 2.1 report the organization received.
// NovrSOC never writes an advisory on its own. Advisories of the NovrSOC platform organization marked shared (TLP clear or
// green only) are readable here and maintained centrally. CVE context (KEV, EPSS, CVSS, open findings) comes from the
// organization's own CVE intelligence; nothing here opens an alert or a case.
import { useCallback, useState, type FormEvent } from 'react';
import { FileText } from 'lucide-react';
import { Drawer, EmptyState, PageHeader, SearchBox, Select, SeverityBadge, Tag, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle } from '@/components/features/vms/ui';
import type { Schemas } from '@/foundation/api/client';
import { intelApi } from '@/foundation/api/modules';
import { useSession } from '@/foundation/session/SessionProvider';
import { DataTable, Field, Loaded, TextInput, fmt } from '@/foundation/ui/pilot';
import { StateTag, selectCls, useAction } from '@/foundation/ui/module';
import { useResource } from '@/foundation/ui/useResource';

type Advisory = Schemas['AdvisoryView'];
type Sev = '' | 'low' | 'medium' | 'high' | 'critical';
const SEV = [['', 'Any severity'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']] as const;
const split = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean);

function AdvisoryDrawer({ id, onClose }: { id: string; onClose: () => void }) {
    const { orgId, can } = useSession();
    const adv = useResource(useCallback(() => intelApi.advisory(orgId, id), [orgId, id]));
    const revs = useResource(useCallback(() => intelApi.advisoryRevisions(orgId, id), [orgId, id]));
    const [l, setL] = useState({ type: 'indicator' as 'indicator' | 'actor', ref: '', why: '' });
    const act = useAction();
    async function link(e: FormEvent) {
        e.preventDefault();
        if (await act.run(() => intelApi.linkAdvisory(orgId, id, { link_type: l.type, ref_id: l.ref.trim(), rationale: l.why.trim() }), 'Association recorded.')) {
            adv.reload(); revs.reload(); setL({ ...l, ref: '', why: '' });
        }
    }
    const a = adv.data;
    return (
        <Drawer open onClose={onClose} title={a?.title ?? 'Advisory'} subtitle={a ? `${a.publisher} · ${a.reference}` : undefined}>
            {!a ? <p className="text-sm text-foreground-muted">{adv.error ? 'The advisory could not be loaded.' : 'Loading…'}</p> : (
                <div className="space-y-4 text-sm">
                    <p className="flex flex-wrap gap-2 items-center">
                        {a.severity ? <SeverityBadge severity={a.severity} /> : <Tag>severity not stated</Tag>}
                        <Tag>TLP:{a.tlp.toUpperCase().replace('_', '+')}</Tag>
                        {a.confidence !== null && a.confidence !== undefined && <Tag>confidence {a.confidence}</Tag>}
                        <StateTag state={a.status === 'active' ? 'active' : 'retired'} label={a.status} />
                        {a.central && <Tag strong>Maintained by NovrSOC (read-only)</Tag>}
                        <Tag>revision {a.revision}</Tag>
                    </p>
                    {a.description && <p className="whitespace-pre-wrap">{a.description}</p>}
                    {a.analyst_notes && <div><p className="text-xs font-semibold">Analyst notes</p><p className="whitespace-pre-wrap text-xs">{a.analyst_notes}</p></div>}
                    <dl className="grid grid-cols-[9rem_1fr] gap-y-1 text-xs">
                        <dt className="text-foreground-muted">Published</dt><dd>{fmt(a.published_at)}</dd>
                        <dt className="text-foreground-muted">Modified</dt><dd>{fmt(a.modified_at)}</dd>
                        <dt className="text-foreground-muted">Source</dt><dd>{a.source}{a.stix_id && <span className="font-mono"> · {a.stix_id}</span>}</dd>
                        <dt className="text-foreground-muted">Affected products</dt><dd>{a.affected_products.join(', ') || '—'}</dd>
                    </dl>
                    <div><p className="text-xs font-semibold">CVEs and this organization</p>
                        {a.cve_context.length === 0 ? <p className="text-xs text-foreground-muted">No CVE is named.</p> : (
                            <DataTable rows={a.cve_context} rowKey={(c) => c.cve_id} columns={[
                                { key: 'c', header: 'CVE', render: (c) => <span className="font-mono">{c.cve_id}</span> },
                                { key: 'k', header: 'KEV', render: (c) => (c.kev ? <Tag strong>known exploited</Tag> : '—') },
                                { key: 'e', header: 'EPSS', render: (c) => (c.epss === null || c.epss === undefined ? 'unavailable' : c.epss.toFixed(3)) },
                                { key: 's', header: 'CVSS', render: (c) => c.cvss_v3 ?? '—' },
                                { key: 'f', header: 'Open findings', render: (c) => c.open_findings },
                            ]} />)}
                    </div>
                    <div><p className="text-xs font-semibold">References</p>
                        <ul className="text-xs list-disc ml-5">{a.external_references.length === 0 ? <li className="text-foreground-muted">None.</li>
                            : a.external_references.map((r, i) => <li key={i}>{r.source_name}{r.external_id && ` ${r.external_id}`}{r.url && <> · <span className="font-mono break-all">{r.url}</span></>}</li>)}</ul></div>
                    <div><p className="text-xs font-semibold">Associations</p>
                        <ul className="text-xs space-y-1">{a.links.length === 0 ? <li className="text-foreground-muted">None.</li> : a.links.map((x) => (
                            <li key={x.id}><Tag>{x.link_type}</Tag> {x.exists ? <strong>{x.label}</strong> : <span className="text-foreground-muted">no longer visible</span>}
                                <span className="block text-foreground-muted">{x.rationale} · {x.created_label} · {fmt(x.created_at)}</span>
                                {can('intel:manage') && !a.central && <button className="underline text-[11px]" onClick={async () => {
                                    if (await act.run(() => intelApi.unlinkAdvisory(orgId, id, x.id), 'Association removed.')) { adv.reload(); revs.reload(); }
                                }}>Remove</button>}</li>))}</ul></div>
                    {can('intel:manage') && !a.central && (
                        <form onSubmit={link} className="grid gap-2 text-xs border-t border-border pt-3">
                            <SectionTitle level={3} title="Add an association" />
                            <Field label="Record type"><select className={selectCls} value={l.type} onChange={(e) => setL({ ...l, type: e.target.value as typeof l.type })}>
                                <option value="indicator">indicator</option><option value="actor">threat actor</option></select></Field>
                            <Field label="Record id"><TextInput required value={l.ref} onChange={(e) => setL({ ...l, ref: e.target.value })} /></Field>
                            <Field label="Rationale"><TextInput required minLength={3} value={l.why} onChange={(e) => setL({ ...l, why: e.target.value })} /></Field>
                            <button className={`${btn('primary')} w-fit`} disabled={act.busy}>Record association</button>
                        </form>
                    )}
                    {act.notice}
                    <div><p className="text-xs font-semibold">History</p>
                        <ul className="text-xs space-y-1">{(revs.data?.items ?? []).map((r) => (
                            <li key={r.id}><Tag>{r.action}</Tag> {r.changed_label} · {fmt(r.changed_at)} <span className="font-mono text-foreground-muted">{r.sha256.slice(0, 12)}</span></li>))}
                            {revs.data && revs.data.items.length === 0 && <li className="text-foreground-muted">{a.central ? 'History is kept by NovrSOC.' : 'No history.'}</li>}</ul></div>
                </div>
            )}
        </Drawer>
    );
}

export default function AdvisoriesPage() {
    const { orgId, can } = useSession();
    const [q, setQ] = useState('');
    const [sev, setSev] = useState<Sev>('');
    const list = useResource(useCallback(() => intelApi.advisories(orgId, { q: q || undefined, severity: sev || undefined }), [orgId, q, sev]));
    const [open, setOpen] = useState<string | null>(null);
    const [preview, setPreview] = useState<Schemas['StixDerivedResult'] | null>(null);
    const [f, setF] = useState({ reference: '', title: '', publisher: '', severity: '' as Sev, cves: '', products: '', url: '', description: '',
        tlp: 'amber' as Schemas['AdvisoryUpsert']['tlp'] });
    const act = useAction();

    async function create(e: FormEvent) {
        e.preventDefault();
        const body: Schemas['AdvisoryUpsert'] = {
            reference: f.reference.trim(), title: f.title.trim(), publisher: f.publisher.trim(), source: 'manual', severity: f.severity || null,
            cves: split(f.cves).map((c) => c.toUpperCase()), affected_products: split(f.products), description: f.description.trim(), tlp: f.tlp,
            external_references: f.url.trim() ? [{ source_name: f.publisher.trim() || 'reference', url: f.url.trim(), external_id: f.reference.trim() }] : [],
            analyst_notes: '', status: 'active', shared: false, confidence: null, published_at: null, modified_at: null,
        };
        if (await act.run(() => intelApi.createAdvisory(orgId, body), 'Advisory recorded.')) { list.reload(); setF({ ...f, reference: '', title: '', cves: '', url: '', description: '' }); }
    }
    async function stix(previewOnly: boolean) {
        const r = await act.run(() => intelApi.importAdvisoriesStix(orgId, { preview: previewOnly, source: null }),
            (x) => (x.preview ? `${x.items.length} STIX report(s) found.` : `${x.created} created, ${x.updated} updated, ${x.skipped} skipped.`));
        if (r) { setPreview(r.preview ? r : null); if (!r.preview) list.reload(); }
    }

    return (
        <>
            <PageHeader title="Threat advisories" icon={FileText}
                description="Advisories recorded from cited publications or derived from STIX reports your feeds delivered, with their CVEs, indicators, actors and history. Nothing is pre-loaded or written by NovrSOC on its own." />
            {act.notice}
            <div className="flex flex-wrap gap-2"><Select label="Severity" options={SEV} value={sev} onChange={setSev} />
                <SearchBox label="Search advisories" placeholder="Title, reference or publisher" value={q} onSubmit={setQ} /></div>
            <Loaded title="Advisories" data={list.data} error={list.error} reload={list.reload} testid="advisories">
                {(d) => d.items.length === 0 ? <EmptyState title="No advisories" body="Record one from a publication you trust, or derive them from STIX reports your sources delivered." />
                    : <DataTable rows={d.items} rowKey={(a) => a.id} columns={[
                        { key: 't', header: 'Advisory', render: (a: Advisory) => <button className="text-left" onClick={() => setOpen(a.id)}><strong className="text-purple">{a.title}</strong>
                            <span className="block text-[11px] text-foreground-muted">{a.publisher} · {a.reference}</span></button> },
                        { key: 's', header: 'Severity', render: (a: Advisory) => (a.severity ? <SeverityBadge severity={a.severity} /> : '—') },
                        { key: 'c', header: 'CVEs', render: (a: Advisory) => <span className="text-xs font-mono">{a.cves.slice(0, 3).join(', ')}{a.cves.length > 3 && ` +${a.cves.length - 3}`}</span> },
                        { key: 'tlp', header: 'TLP', render: (a: Advisory) => <Tag>{a.tlp}</Tag> },
                        { key: 'd', header: 'Updated', render: (a: Advisory) => <span className="text-xs">{fmt(a.modified_at ?? a.published_at ?? a.created_at)}</span> },
                        { key: 'o', header: 'Owner', render: (a: Advisory) => (a.central ? <Tag strong>NovrSOC</Tag> : <Tag>this organization</Tag>) },
                    ]} />}
            </Loaded>
            {can('intel:manage') && (
                <Card>
                    <SectionTitle title="From STIX reports" hint="Preview first: nothing changes until you import" />
                    <div className="mt-2 flex gap-2"><button className={btn('secondary')} disabled={act.busy} onClick={() => stix(true)}>Preview</button>
                        <button className={btn('primary')} disabled={act.busy || !preview} onClick={() => stix(false)}>Import</button></div>
                    {preview && <ul className="mt-2 text-xs space-y-0.5">{preview.items.map((i) => <li key={i.stix_id}><Tag>{i.action}</Tag> {i.name || i.stix_id} <span className="text-foreground-muted">{i.reason}</span></li>)}</ul>}
                </Card>
            )}
            {can('intel:manage') && (
                <Card>
                    <SectionTitle title="Record an advisory" hint="Cite the publication; TLP defaults to amber" />
                    <form onSubmit={create} className="mt-3 grid sm:grid-cols-3 gap-2 items-end text-xs">
                        <Field label="Reference"><TextInput required value={f.reference} onChange={(e) => setF({ ...f, reference: e.target.value })} /></Field>
                        <Field label="Title"><TextInput required minLength={3} value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} /></Field>
                        <Field label="Publisher"><TextInput required minLength={2} value={f.publisher} onChange={(e) => setF({ ...f, publisher: e.target.value })} /></Field>
                        <Field label="Severity"><select className={selectCls} value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value as Sev })}>
                            {SEV.map(([v, l]) => <option key={v} value={v}>{v ? l : 'not stated'}</option>)}</select></Field>
                        <Field label="CVEs (comma separated)"><TextInput value={f.cves} onChange={(e) => setF({ ...f, cves: e.target.value })} /></Field>
                        <Field label="Affected products"><TextInput value={f.products} onChange={(e) => setF({ ...f, products: e.target.value })} /></Field>
                        <Field label="TLP"><select className={selectCls} value={f.tlp} onChange={(e) => setF({ ...f, tlp: e.target.value as typeof f.tlp })}>
                            {['clear', 'green', 'amber', 'amber_strict', 'red'].map((t) => <option key={t}>{t}</option>)}</select></Field>
                        <Field label="Publication URL"><TextInput value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} /></Field>
                        <Field label="Description"><TextInput value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
                        <button className={`${btn('primary', 'md')} w-fit`} disabled={act.busy}>Record advisory</button>
                    </form>
                </Card>
            )}
            {open && <AdvisoryDrawer id={open} onClose={() => { setOpen(null); list.reload(); }} />}
        </>
    );
}
