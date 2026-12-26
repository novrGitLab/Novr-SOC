'use client';

import { Value, humanize } from '@/components/features/vms/RecordOverlay';
import Link from 'next/link';
import { useCallback, useState } from 'react';
import { useParams } from 'next/navigation';
import { ArrowLeft, Download, FileBarChart } from 'lucide-react';
import { Notice, PageHeader, btn, type Msg } from '@/components/features/vms/kit';
import { Card, SectionTitle, StatusPill } from '@/components/features/vms/ui';
import { ApiError, STATE_TEXT, uiState } from '@/foundation/api/errors';
import { reportsApi } from '../api';
import { useSession } from '@/foundation/session/SessionProvider';
import { ApiErrorState, LoadingState } from '@/foundation/ui/states';
import { REPORT_LABEL, SECTION_STATE, fmtDateTime } from '@/foundation/ui/sources';
import { BarList } from '@/components/features/vms/charts';
import { CATEGORY_OF, TITLE_OF } from '../_ui/catalog';
import { useResource } from '@/foundation/ui/useResource';

/** Saves the file exactly as served (no BOM), so its SHA-256 matches the one shown. */
function saveExact(filename: string, text: string, type: string) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = Object.assign(document.createElement('a'), { href: url, download: filename });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const label = humanize;

const STEPS = [['queued', 'Requested'], ['generating', 'Generating'], ['ready', 'Generated'], ['delivered', 'Delivered']] as const;

/** Requested, generating, generated, delivered. Delivery is not recorded by the platform, so that step is never shown as reached. */
function Lifecycle({ status }: { status: 'queued' | 'generating' | 'ready' | 'failed' }) {
    const at = status === 'failed' ? 1 : STEPS.findIndex(([k]) => k === status);
    return (
        <ol className="flex flex-wrap gap-2 text-xs" aria-label="Report lifecycle" data-testid="report-lifecycle" data-status={status}>
            {STEPS.map(([k, l], i) => {
                const reached = i <= at && status !== 'failed' ? true : status === 'failed' && i === 0;
                const tone = status === 'failed' && i === 1 ? 'border-red text-red font-semibold' : reached ? 'border-green text-green font-semibold' : 'border-border text-foreground-muted';
                return <li key={k} className={`rounded-full border px-3 py-1 ${tone}`} aria-current={i === at ? 'step' : undefined}>{status === 'failed' && i === 1 ? 'Failed' : l}{k === 'delivered' && ' (not tracked)'}</li>;
            })}
        </ol>
    );
}

/** The numeric figures of a section as charts: a flat map of counts becomes a bar list; every other figure stays in the table below. */
function SectionCharts({ data }: { data: Record<string, unknown> }) {
    const maps = Object.entries(data).filter(([, v]) => v && typeof v === 'object' && !Array.isArray(v)
        && Object.keys(v as object).length > 0 && Object.values(v as object).every((x) => typeof x === 'number' && Number.isFinite(x)));
    if (!maps.length) return null;
    return (
        <div className="mt-3 space-y-3">
            {maps.map(([k, v]) => (
                <div key={k}><p className="text-[11px] uppercase tracking-wider text-foreground-muted mb-1">{label(k)}</p>
                    <BarList label={label(k)} items={Object.entries(v as Record<string, number>).sort((a, b) => b[1] - a[1]).slice(0, 12).map(([n, c]) => ({ key: n, label: label(n), value: c }))} /></div>
            ))}
        </div>
    );
}

/** Renders one section's figures: scalars as rows, objects as nested rows, lists of records as small lists. */
function Figures({ data }: { data: Record<string, unknown> }) {
    const entries = Object.entries(data);
    if (!entries.length) return null;
    return (
        <dl className="mt-2 grid grid-cols-[minmax(8rem,12rem)_minmax(0,1fr)] gap-y-1.5 text-sm">
            {entries.map(([k, v]) => (
                <div key={k} className="contents">
                    <dt className="text-foreground-muted">{label(k)}</dt>
                    <dd className="min-w-0 wrap-any"><Value v={v} /></dd>
                </div>
            ))}
        </dl>
    );
}

export default function ReportDetailPage() {
    const { id } = useParams<{ id: string }>();
    const { orgId, session } = useSession();
    const { data: r, error } = useResource(useCallback(() => reportsApi.detail(orgId, id), [orgId, id]));
    const [msg, setMsg] = useState<Msg>(null);

    async function download() {
        setMsg(null);
        try { const f = await reportsApi.download(orgId, id); saveExact(f.filename, f.text, f.type); }
        catch (e) { setMsg({ ok: false, text: (e instanceof ApiError && e.message) || STATE_TEXT[uiState(e)].body }); }
    }

    return (
        <>
            <PageHeader title={r ? (REPORT_LABEL[r.type] ?? r.type.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase())) : 'Report'} icon={FileBarChart}
                meta={r && <><span>{new Date(r.period_start).toLocaleDateString('en-GB')} – {new Date(r.period_end).toLocaleDateString('en-GB')}</span><span>Requested {fmtDateTime(r.created_at)}</span></>}
                actions={<>
                    {r?.status === 'ready' && <button className={btn('primary')} onClick={() => void download()} data-testid="report-download"><Download className="w-3.5 h-3.5" aria-hidden /> Download {r.format.toUpperCase()}</button>}
                    {r?.status === 'ready' && <button className={btn('secondary')} onClick={() => window.print()} data-testid="report-print">Print</button>}
                    <Link href="/app/reports/library" className={btn('secondary')}><ArrowLeft className="w-3.5 h-3.5" aria-hidden /> All reports</Link>
                </>} />
            <Notice msg={msg} />
            {error ? <div data-testid="report-error"><ApiErrorState error={error} /></div>
                : !r ? <LoadingState label="Loading report" />
                : (
                    <>
                        <Card>
                            <SectionTitle title="Report" hint={`${CATEGORY_OF[r.type] ?? 'Report'} · ${TITLE_OF[r.type] ?? r.type}`} />
                            <div className="mt-3 space-y-3" data-testid="report-meta">
                                <Lifecycle status={r.status} />
                                <dl className="grid grid-cols-2 md:grid-cols-4 gap-3 text-sm">
                                    <div><dt className="text-[11px] uppercase text-foreground-muted">Organization scope</dt><dd>{session.active_org.name}</dd></div>
                                    <div><dt className="text-[11px] uppercase text-foreground-muted">Period</dt><dd>{new Date(r.period_start).toLocaleDateString('en-GB')} – {new Date(r.period_end).toLocaleDateString('en-GB')}</dd></div>
                                    <div><dt className="text-[11px] uppercase text-foreground-muted">Data as of</dt><dd>{fmtDateTime(r.created_at)}</dd></div>
                                    <div><dt className="text-[11px] uppercase text-foreground-muted">Output</dt><dd>{r.format.toUpperCase()}{r.sha256 ? ' · checksum verified on download' : ''}</dd></div>
                                </dl>
                                <p className="text-xs text-foreground-muted">Delivery history: none recorded (reports are downloaded, not sent). Who generated this report is in the <Link className="text-purple hover:underline" href="/app/audit">audit log</Link>.</p>
                            </div>
                        </Card>
                        {r.status === 'failed' && <Card><p className="text-sm font-bold">This report could not be generated</p><p className="text-xs text-foreground-muted mt-1">{r.failure_reason || 'No reason was recorded.'}</p></Card>}
                        <div className="grid gap-4 md:grid-cols-2" data-testid="report-sections">
                            {r.sections.map((s) => {
                                const st = SECTION_STATE[s.state] ?? { label: s.state, tone: 'neutral' as const };
                                return (
                                    <Card key={s.key} aria-label={s.title}>
                                        <div data-section={s.key} data-state={s.state}>
                                            <SectionTitle title={s.title} level={3} action={<StatusPill tone={st.tone} label={st.label} />} />
                                            {s.note && <p className="text-[11px] text-foreground-muted mt-1">{s.note}</p>}
                                            <SectionCharts data={s.data as Record<string, unknown>} />
                                            <Figures data={s.data as Record<string, unknown>} />
                                        </div>
                                    </Card>
                                );
                            })}
                        </div>
                        {r.sha256 && <p className="text-[11px] text-foreground-muted break-all">SHA-256 of the stored report: <span className="font-mono">{r.sha256}</span>. The API verifies it on every download.</p>}
                    </>
                )}
        </>
    );
}
