'use client';

// Add network wizard: 1 name, 2 type, 3 ranges, 4 review and create, 5 connector install instructions.
import Link from 'next/link';
import { useState } from 'react';
import { ArrowLeft, ArrowRight, Cable, Check } from 'lucide-react';
import { PageHeader, btn } from '@/components/features/vms/kit';
import { Card, SectionTitle } from '@/components/features/vms/ui';
import { useSession } from '@/foundation/session/SessionProvider';
import { EmptyState } from '@/components/features/vms/kit';
import { Field, TextInput } from '@/foundation/ui/pilot';
import { useAction } from '@/foundation/ui/module';
import { ENVIRONMENTS, envLabel, networksApi, rangeProblem, type ConnectorInstall, type NetworkCreate, type NetworkDetail } from '../api';
import { InstallPanel } from '../_components/InstallPanel';

const STEPS = ['Name', 'Type', 'Address ranges', 'Review', 'Install connector'] as const;

export default function NewNetworkPage() {
    const { orgId, can } = useSession();
    const [step, setStep] = useState(0);
    const [name, setName] = useState('');
    const [description, setDescription] = useState('');
    const [environment, setEnvironment] = useState<NetworkCreate['environment']>('office');
    const [rangesText, setRangesText] = useState('');
    const [created, setCreated] = useState<NetworkDetail | null>(null);
    const [connectorName, setConnectorName] = useState('Connector 1');
    const [install, setInstall] = useState<ConnectorInstall | null>(null);
    const [live, setLive] = useState<NetworkDetail | null>(null);
    const act = useAction();

    if (!can('networks:manage')) {
        return <><PageHeader title="Add network" icon={Cable} /><Card><EmptyState title="Not available for your role" body="Ask an administrator of your organization to register networks." /></Card></>;
    }
    const ranges = [...new Set(rangesText.split(/[\s,]+/).map((r) => r.trim()).filter(Boolean))];
    const problems = ranges.map((r) => [r, rangeProblem(r)] as const).filter((x) => x[1]);
    const valid = [name.trim().length >= 3, true, ranges.length > 0 && problems.length === 0 && ranges.length <= 16, true][step] ?? true;

    const create = () => act.run(async () => {
        const d = await networksApi.create(orgId, { name: name.trim(), description: description.trim(), environment, cidrs: ranges });
        setCreated(d); setStep(4);
    }, 'Network registered. Its ranges are waiting for approval.');
    const generate = () => act.run(async () => {
        if (!created) return;
        setInstall(await networksApi.addConnector(orgId, created.network.id, connectorName.trim() || 'Connector 1'));
    });
    const reload = async () => { if (created) setLive(await networksApi.get(orgId, created.network.id).catch(() => null)); };

    return (
        <>
            <PageHeader title="Add network" icon={Cable}
                description="Register a private network, tell NovrSOC which address ranges it owns, then install a connector inside it."
                actions={<Link href="/app/networks" className={btn('secondary')}><ArrowLeft className="w-3.5 h-3.5" aria-hidden />All networks</Link>} />
            <nav aria-label="Steps" data-testid="wizard-steps">
                <ol className="flex flex-wrap gap-2">
                    {STEPS.map((s, i) => (
                        <li key={s} aria-current={i === step ? 'step' : undefined}
                            className={`flex items-center gap-1.5 text-xs rounded-full border px-3 py-1 ${i === step ? 'border-purple text-purple font-semibold' : i < step ? 'border-border text-foreground' : 'border-border text-foreground-muted'}`}>
                            {i < step ? <Check className="w-3 h-3" aria-hidden /> : <span className="tabular-nums">{i + 1}</span>}{s}
                        </li>
                    ))}
                </ol>
            </nav>
            {act.notice}
            {step === 0 && (
                <Card><SectionTitle title="Name your network" hint="Customers and analysts will see this name" />
                    <div className="mt-3 grid gap-3 max-w-xl">
                        <Field label="Network name (3 to 120 characters)"><TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={120} placeholder="Lagos head office" data-testid="network-name" /></Field>
                        <Field label="Description (optional)"><TextInput value={description} onChange={(e) => setDescription(e.target.value)} maxLength={500} placeholder="Finance and administration LAN" data-testid="network-description" /></Field>
                    </div></Card>
            )}
            {step === 1 && (
                <Card><SectionTitle title="What kind of network is it?" />
                    <div role="radiogroup" aria-label="Environment type" className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                        {ENVIRONMENTS.map(([v, label, hint]) => (
                            <label key={v} className={`cursor-pointer rounded-xl border p-3 text-sm ${environment === v ? 'border-purple ring-1 ring-purple' : 'border-border'}`}>
                                <input type="radio" name="env" value={v} checked={environment === v} onChange={() => setEnvironment(v)} className="sr-only" />
                                <span className="font-semibold text-foreground">{label}</span><span className="block text-[11px] text-foreground-muted">{hint}</span>
                            </label>
                        ))}
                    </div></Card>
            )}
            {step === 2 && (
                <Card><SectionTitle title="Authorized address ranges" hint="Only ranges you own. A platform administrator approves each range before anything is routed" />
                    <div className="mt-3 max-w-xl space-y-2">
                        <Field label="One range per line, for example 192.168.10.0/24 (private IPv4, /16 to /32)">
                            <textarea value={rangesText} onChange={(e) => setRangesText(e.target.value)} rows={5} data-testid="network-ranges"
                                className="bg-card border border-border rounded-lg px-2.5 py-2 text-sm font-mono text-foreground focus:outline-none focus:ring-2 focus:ring-purple/40" placeholder={'192.168.10.0/24\n10.20.0.0/22'} />
                        </Field>
                        {problems.map(([r, p]) => <p key={r} role="alert" className="text-[11px] text-red"><code>{r}</code>: {p}</p>)}
                        {ranges.length > 16 && <p role="alert" className="text-[11px] text-red">At most 16 ranges at once. Add more later from the network page.</p>}
                        <p className="text-[11px] text-foreground-muted">A range can belong to one network only. Ranges that overlap one already registered are refused.</p>
                    </div></Card>
            )}
            {step === 3 && (
                <Card data-testid="wizard-review"><SectionTitle title="Review and create" />
                    <dl className="mt-3 grid gap-2 text-sm sm:grid-cols-[10rem_1fr] max-w-2xl">
                        <dt className="text-foreground-muted">Name</dt><dd className="font-semibold">{name.trim()}</dd>
                        <dt className="text-foreground-muted">Description</dt><dd>{description.trim() || '—'}</dd>
                        <dt className="text-foreground-muted">Type</dt><dd>{envLabel(environment)}</dd>
                        <dt className="text-foreground-muted">Ranges</dt><dd className="font-mono text-xs">{ranges.join(', ')}</dd>
                    </dl>
                    <p className="mt-3 text-[11px] text-foreground-muted max-w-2xl">Creating the network does not authorize scanning and does not open any access. Each range waits for approval. Vulnerability scanning is authorized separately.</p></Card>
            )}
            {step === 4 && created && (
                <>
                    <Card><SectionTitle title="Network registered" hint={created.network.name} />
                        <p className="mt-2 text-xs text-foreground-muted">Its {created.cidrs.length} range(s) are waiting for approval. You can install the connector now; it carries no traffic until a range is approved.</p>
                        {!install && (
                            <div className="mt-3 flex flex-wrap items-end gap-2">
                                <Field label="Connector name"><TextInput value={connectorName} onChange={(e) => setConnectorName(e.target.value)} maxLength={120} data-testid="connector-name" /></Field>
                                <button className={btn('primary', 'md')} disabled={act.busy} onClick={() => void generate()} data-testid="generate-command">Generate install command</button>
                            </div>
                        )}
                    </Card>
                    {install && <InstallPanel install={install} current={(live ?? created).connectors.find((c) => c.id === install.connector.id)} reload={() => void reload()} />}
                    <div><Link href={`/app/networks/${created.network.id}`} className={btn('secondary', 'md')} data-testid="open-network">Open the network</Link></div>
                </>
            )}
            {step < 4 && (
                <div className="flex gap-2">
                    <button className={btn('secondary', 'md')} disabled={step === 0 || act.busy} onClick={() => setStep(step - 1)}><ArrowLeft className="w-3.5 h-3.5" aria-hidden />Back</button>
                    {step < 3 ? <button className={btn('primary', 'md')} disabled={!valid} onClick={() => setStep(step + 1)} data-testid="wizard-next">Next<ArrowRight className="w-3.5 h-3.5" aria-hidden /></button>
                        : <button className={btn('primary', 'md')} disabled={act.busy} onClick={() => void create()} data-testid="wizard-create">{act.busy ? 'Creating…' : 'Create network'}</button>}
                </div>
            )}
        </>
    );
}
