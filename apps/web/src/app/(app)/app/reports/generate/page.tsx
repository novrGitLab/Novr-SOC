'use client';

// The guided report builder. The API generates stored report types from the organization's records, so the builder offers exactly that:
// pick a template, confirm the organization, choose the period, review what the template includes, then generate.
// Recipients, visual layout and scheduling are not backend features yet and are shown as such rather than simulated.
import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { FileBarChart } from 'lucide-react';
import { Notice, PageHeader, Select, btn, type Msg } from '@/components/features/vms/kit';
import { Card, SectionTitle } from '@/components/features/vms/ui';
import { ApiError, STATE_TEXT, uiState } from '@/foundation/api/errors';
import { newIdempotencyKey } from '@/foundation/api/paths';
import { useSession } from '@/foundation/session/SessionProvider';
import { Field, TextInput } from '@/foundation/ui/pilot';
import { initialParam } from '@/foundation/ui/module';
import { reportsApi } from '../api';
import { PERIODS, TEMPLATES, type ReportTypeKey } from '../_ui/catalog';

const STEPS = ['Template', 'Organization', 'Period', 'Contents', 'Review'] as const;
const FORMATS = [['json', 'JSON'], ['csv', 'CSV']] as const;

export default function GeneratePage() {
    const router = useRouter();
    const { orgId, can, session } = useSession();
    const initial = initialParam('type');
    const [step, setStep] = useState(initial ? 1 : 0);
    const [tpl, setTpl] = useState<string>(TEMPLATES.find((t) => t.type === initial)?.key ?? '');
    const [range, setRange] = useState<'preset' | 'custom'>('preset');
    const [days, setDays] = useState<(typeof PERIODS)[number][0]>((['7', '30', '90', '365'].includes(initialParam('days')) ? initialParam('days') : '30') as (typeof PERIODS)[number][0]);
    const [from, setFrom] = useState('');
    const [to, setTo] = useState('');
    const [format, setFormat] = useState<'json' | 'csv'>('json');
    const [msg, setMsg] = useState<Msg>(null);
    const [busy, setBusy] = useState(false);
    const [key] = useState(() => newIdempotencyKey('report'));
    const t = TEMPLATES.find((x) => x.key === tpl);
    const customOk = range === 'preset' || (from && to && new Date(from) < new Date(to) && new Date(to) <= new Date());
    const canNext = [!!t?.type, true, !!customOk, true][step] ?? false;

    async function generate() {
        if (!t?.type) return;
        setBusy(true); setMsg(null);
        try {
            const end = range === 'custom' ? new Date(`${to}T23:59:59`) : new Date();
            const start = range === 'custom' ? new Date(`${from}T00:00:00`) : new Date(end.getTime() - Number(days) * 86_400_000);
            const r = await reportsApi.requestPeriod(orgId, t.type as ReportTypeKey, format, key, start, end);
            router.push(`/app/reports/${r.id}`);
        } catch (err) { setMsg({ ok: false, text: (err instanceof ApiError && err.message) || STATE_TEXT[uiState(err)].body }); setBusy(false); }
    }
    if (!can('reports:manage')) return <><PageHeader title="Generate a report" icon={FileBarChart} /><Card><p className="text-sm">Generating reports needs the report management permission. Ask an administrator of {session.active_org.name}.</p></Card></>;
    return (
        <>
            <PageHeader title="Generate a report" icon={FileBarChart} description="Template-driven generation from the records NovrSOC holds. Nothing is estimated; every section states whether its source was available." />
            <ol className="flex flex-wrap gap-2 text-xs" aria-label="Steps">
                {STEPS.map((s, i) => <li key={s} aria-current={i === step ? 'step' : undefined} className={`rounded-full border px-3 py-1 ${i === step ? 'border-purple text-purple font-semibold' : i < step ? 'border-border text-foreground' : 'border-border text-foreground-muted'}`}>{i + 1}. {s}</li>)}
            </ol>
            <Card>
                {step === 0 && (
                    <fieldset data-testid="wizard-template"><legend className="sr-only">Template</legend>
                        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2">
                            {TEMPLATES.map((x) => (
                                <label key={x.key} className={`block rounded-xl border p-3 text-sm ${x.type ? 'cursor-pointer' : 'opacity-60'} ${tpl === x.key ? 'border-purple ring-2 ring-purple/30' : 'border-border'}`}>
                                    <input type="radio" name="tpl" className="sr-only" disabled={!x.type} checked={tpl === x.key} onChange={() => setTpl(x.key)} />
                                    <span className="text-[11px] uppercase text-foreground-muted">{x.category}</span>
                                    <span className="block font-semibold">{x.title}</span><span className="block text-xs text-foreground-muted">{x.summary}</span>
                                    {x.dependency && <span className="block text-[11px] text-red mt-1">Not available yet: {x.dependency}</span>}
                                </label>
                            ))}
                        </div>
                    </fieldset>
                )}
                {step === 1 && <div><SectionTitle title="Organization scope" /><p className="mt-2 text-sm">This report covers <span className="font-semibold">{session.active_org.name}</span> only. A report is never generated across organizations; to report on another organization, switch to it first.</p></div>}
                {step === 2 && (
                    <div className="space-y-3"><SectionTitle title="Reporting period" />
                        <Select label="Range" options={[['preset', 'Preset'], ['custom', 'Custom dates']] as const} value={range} onChange={setRange} />
                        {range === 'preset' ? <Select label="Period" options={PERIODS} value={days} onChange={setDays} /> : (
                            <div className="flex gap-3"><Field label="From"><TextInput type="date" value={from} onChange={(e) => setFrom(e.target.value)} /></Field><Field label="To"><TextInput type="date" value={to} max={new Date().toISOString().slice(0, 10)} onChange={(e) => setTo(e.target.value)} /></Field></div>)}
                        {!customOk && <p className="text-xs text-red">Choose a start before the end, and an end that is not in the future.</p>}
                    </div>
                )}
                {step === 3 && t && (
                    <div className="space-y-2"><SectionTitle title="What this template includes" />
                        <p className="text-sm">{t.summary} Its sections are fixed by the template; each one is shown with the state of its source (available, no records, not configured or not permitted for your role).</p>
                        <p className="text-xs text-foreground-muted">Charts on the report page are drawn from the sections&apos; own figures. Choosing individual metrics, chart layout or recipients is not supported by the report API yet.</p>
                        <Select label="Download format" options={FORMATS} value={format} onChange={setFormat} />
                    </div>
                )}
                {step === 4 && t && (
                    <div className="space-y-2" data-testid="wizard-review"><SectionTitle title="Review" />
                        <dl className="text-sm grid grid-cols-[10rem_1fr] gap-y-1">
                            <dt className="text-foreground-muted">Template</dt><dd>{t.title}</dd><dt className="text-foreground-muted">Organization</dt><dd>{session.active_org.name}</dd>
                            <dt className="text-foreground-muted">Period</dt><dd>{range === 'custom' ? `${from} to ${to}` : PERIODS.find((p) => p[0] === days)?.[1]}</dd><dt className="text-foreground-muted">Format</dt><dd>{format.toUpperCase()}</dd>
                            <dt className="text-foreground-muted">Recipients</dt><dd>None: report delivery is not available yet; download the report from its page.</dd>
                        </dl>
                        <Notice msg={msg} />
                    </div>
                )}
                <div className="mt-4 flex gap-2">
                    <button className={btn('secondary')} disabled={step === 0 || busy} onClick={() => setStep(step - 1)}>Back</button>
                    {step < 4 ? <button className={btn('primary')} disabled={!canNext} onClick={() => setStep(step + 1)}>Next</button>
                        : <button className={btn('primary')} disabled={busy} onClick={() => void generate()} data-testid="wizard-generate">Generate report</button>}
                </div>
            </Card>
        </>
    );
}
