import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';

const domainLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
export function lookupTarget(raw: unknown) {
    if (typeof raw !== 'string' || raw.length > 2048) return null;
    const value = raw.trim();
    let host = value;
    if (/^https?:\/\//i.test(value)) {
        try {
            const url = new URL(value);
            if (url.username || url.password) return null;
            host = url.hostname;
        } catch { return null; }
    }
    if (isIP(host) === 4) return { host, kind: 'ip' as const };
    if (/[^\p{L}\p{N}.\u3002\uFF0E\uFF61-]/u.test(host)) return null;
    host = domainToASCII(host).toLowerCase().replace(/\.$/, '');
    const labels = host.split('.');
    if (host.length > 253 || labels.length < 2 || !labels.every(s => domainLabel.test(s)) || /^\d+$/.test(labels.at(-1)!)) return null;
    return { host, kind: 'domain' as const };
}

const feeds = {
    ip: { name: 'IPsum (level 3)', url: 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt', refreshMs: 3600000 },
    domain: { name: 'CERT Polska Warning List', url: 'https://hole.cert.pl/domains/v2/domains.txt', refreshMs: 300000 },
} as const;

type Kind = keyof typeof feeds;
type Snapshot = { values: Set<string>; fetchedAt: number };
type Cache = { snapshot?: Snapshot; loading?: Promise<Snapshot>; retryAfter: number };
const caches: Record<Kind, Cache> = { ip: { retryAfter: 0 }, domain: { retryAfter: 0 } };

export async function boundedText(body: ReadableStream<Uint8Array> | null, limit: number) {
    if (!body) throw new Error('Empty body');
    const reader = body.getReader();
    const decoder = new TextDecoder();
    let size = 0, result = '';
    try {
        while (true) {
            const { done, value } = await reader.read();
            if (done) return result + decoder.decode();
            size += value.byteLength;
            if (size > limit) {
                await reader.cancel();
                throw new RangeError('Body too large');
            }
            result += decoder.decode(value, { stream: true });
        }
    } finally { reader.releaseLock(); }
}

async function download(kind: Kind): Promise<Snapshot> {
    const response = await fetch(feeds[kind].url, { redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(12000) });
    if (!response.ok) throw new Error('Feed unavailable');
    const values = new Set<string>();
    for (const line of (await boundedText(response.body, 16 * 1024 * 1024)).split('\n')) {
        const item = lookupTarget(line.trim());
        if (item?.kind === kind) values.add(item.host);
    }
    if (!values.size) throw new Error('Empty feed');
    return { values, fetchedAt: Date.now() };
}

async function snapshot(kind: Kind) {
    const cache = caches[kind];
    if (cache.snapshot && Date.now() - cache.snapshot.fetchedAt < feeds[kind].refreshMs) return cache.snapshot;
    if (Date.now() < cache.retryAfter) throw new Error('Feed unavailable');
    cache.loading ??= download(kind).then(fresh => {
        cache.snapshot = fresh;
        return fresh;
    }).catch(error => {
        cache.retryAfter = Date.now() + 30000;
        throw error;
    }).finally(() => { cache.loading = undefined; });
    return cache.loading;
}

export async function reputation(target: NonNullable<ReturnType<typeof lookupTarget>>) {
    const { values, fetchedAt } = await snapshot(target.kind);
    let candidate = target.host;
    while (!values.has(candidate) && target.kind === 'domain' && candidate.includes('.')) {
        candidate = candidate.slice(candidate.indexOf('.') + 1);
    }
    return { host: target.host, listed: values.has(candidate), source: feeds[target.kind].name, fetched_at: new Date(fetchedAt).toISOString() };
}
