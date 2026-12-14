'use client';

import { useState, type FormEvent } from 'react';

type Result = { host: string; listed: boolean; source: string; fetched_at: string };

export function HomepageScanner() {
    const [input, setInput] = useState('');
    const [result, setResult] = useState<Result | null>(null);
    const [message, setMessage] = useState('');
    const [busy, setBusy] = useState(false);

    async function check(event: FormEvent) {
        event.preventDefault();
        if (busy) return;
        setResult(null);
        setMessage('');
        setBusy(true);
        try {
            let target = input.trim();
            if (/^https?:\/\//i.test(target)) {
                const url = new URL(target);
                if (url.username || url.password) throw new Error('Remove login details from the URL.');
                target = url.hostname;
            }
            const response = await fetch('/public/lookup', {
                method: 'POST', credentials: 'omit', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target }), signal: AbortSignal.timeout(20000),
            });
            if (response.status === 429) throw new Error('Too many lookups. Please try again in a minute.');
            const data = await response.json();
            if (!response.ok) throw new Error(data.message || 'The lookup is temporarily unavailable.');
            setResult(data);
        } catch (e) {
            setMessage(e instanceof TypeError ? 'Check the address and try again.' : e instanceof Error ? e.message : 'Please try again.');
        } finally { setBusy(false); }
    }

    return <div className="rounded-3xl border border-gray-200 bg-white p-6 text-left shadow-xl">
        <form onSubmit={check} className="flex flex-col gap-3 sm:flex-row">
            <input aria-label="IP address, domain or URL" required maxLength={2048} value={input}
                onChange={e => { setInput(e.target.value); setResult(null); setMessage(''); }} disabled={busy}
                placeholder="IPv4 address, domain or URL" className="min-w-0 flex-1 rounded-xl border border-gray-300 px-4 py-3 text-sm text-gray-900 focus:ring-2 focus:ring-purple-500" />
            <button disabled={busy || !input.trim()} className="rounded-xl bg-purple px-6 py-3 text-sm font-bold text-white hover:bg-purple-hover disabled:opacity-50">
                {busy ? 'Checking…' : 'Check indicator'}
            </button>
        </form>
        <div aria-live="polite">
            {message && <p className="mt-4 text-sm text-red-700">{message}</p>}
            {result && <div className="mt-4 rounded-xl bg-gray-50 p-4 text-sm text-gray-800">
                <strong>{result.listed ? 'Listed' : 'No listing found'}</strong> · <span className="break-all">{result.host}</span>
                <p className="mt-1">{result.source} · Feed retrieved {new Date(result.fetched_at).toLocaleString()}.</p>
                {!result.listed && <p className="mt-1">An unlisted address can still be harmful.</p>}
            </div>}
        </div>
        <p className="mt-4 text-xs leading-relaxed text-gray-600">IPv4 lookups use IPsum level 3. Domains and URL hostnames use the CERT Polska Warning List. Only the hostname is checked.</p>
        <a className="mt-3 inline-block text-sm font-semibold text-purple underline" href="/app/insights">Open your organisation’s threat intelligence →</a>
    </div>;
}
