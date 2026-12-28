'use client';

// The Linux connector install screen: the single-use command (copy), what it does, enrollment status and troubleshooting.
import { useEffect, useState } from 'react';
import { CheckCircle2, Copy, Loader2 } from 'lucide-react';
import { btn } from '@/components/features/vms/kit';
import { Card, SectionTitle } from '@/components/features/vms/ui';
import { fmt } from '@/foundation/ui/pilot';
import { CONNECTOR_STATE, type ConnectorInstall, type ConnectorView } from '../api';

export function InstallPanel({ install, current, reload }: { install: ConnectorInstall; current: ConnectorView | undefined; reload: () => void }) {
    const [copied, setCopied] = useState(false);
    const status = current?.status ?? install.connector.status;
    const enrolled = status === 'enrolled';
    useEffect(() => {
        if (enrolled) return;
        const t = setInterval(reload, 5000);                      // watch for the connector enrolling
        return () => clearInterval(t);
    }, [enrolled, reload]);
    const copy = () => { void navigator.clipboard?.writeText(install.command).then(() => { setCopied(true); setTimeout(() => setCopied(false), 2000); }); };
    return (
        <Card data-testid="connector-install">
            <SectionTitle title={`Install connector: ${install.connector.name}`} hint="Run this once on a Linux server (Ubuntu or Debian) inside the network" />
            <div className="mt-3 space-y-3">
                <div className="relative">
                    <pre className="text-[11px] leading-relaxed bg-card-muted border border-border rounded-xl p-3 pr-24 overflow-x-auto whitespace-pre-wrap break-all" data-testid="connector-command">{install.command}</pre>
                    <button className={`${btn('secondary')} absolute right-2 top-2`} onClick={copy} data-testid="copy-command"><Copy className="w-3.5 h-3.5" aria-hidden />{copied ? 'Copied' : 'Copy'}</button>
                </div>
                <p className="text-[11px] text-foreground-muted">Works once and expires at <strong className="text-foreground">{fmt(install.expires_at)}</strong>. It is not shown again after you leave this screen; you can generate a new one.</p>
                <div role="status" aria-live="polite" className="flex items-center gap-2 text-xs font-semibold rounded-xl border border-border p-3" data-testid="enrollment-status">
                    {enrolled ? <><CheckCircle2 className="w-4 h-4 text-green" aria-hidden />Connector enrolled{current ? `: ${CONNECTOR_STATE[current.state].label.toLowerCase()}` : ''}. It will report here every minute.</>
                        : <><Loader2 className="w-4 h-4 motion-safe:animate-spin" aria-hidden />Waiting for the connector to enroll…</>}
                </div>
                <ul className="list-disc pl-5 space-y-1 text-[11px] text-foreground-muted">{install.notes.map((n) => <li key={n}>{n}</li>)}</ul>
                <details className="text-xs">
                    <summary className="cursor-pointer font-semibold text-foreground">Troubleshooting</summary>
                    <ul className="list-disc pl-5 mt-2 space-y-1 text-foreground-muted">
                        <li>“This installation link is not valid”: the command expired or was already used. Generate a new one.</li>
                        <li>The server must reach this portal over HTTPS (port 443) and the internet for package installation. No inbound port is needed.</li>
                        <li>Only Ubuntu and Debian with systemd are supported. Run the command as an administrator (sudo).</li>
                        <li>After install, check the service: <code>systemctl status novrsoc-connector</code> and its log: <code>journalctl -u novrsoc-connector -f</code>.</li>
                        <li>If the connector shows offline, confirm the server clock is correct and outbound HTTPS is not blocked by a proxy or firewall.</li>
                        <li>Ranges must be approved before any traffic is carried. Approval is separate from scanning authorization.</li>
                    </ul>
                </details>
            </div>
        </Card>
    );
}
