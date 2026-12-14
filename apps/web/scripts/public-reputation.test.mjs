import test from 'node:test';
import assert from 'node:assert/strict';
import { loadGraph } from './lib/ts-graph.mjs';

const { POST } = await loadGraph('src/app/public/lookup/route.ts');
const request = (target, methodHeaders = {}) => new Request('https://example.com/public/lookup', {
    method: 'POST', headers: { 'Content-Type': 'application/json', ...methodHeaders }, body: JSON.stringify({ target }),
});

test('domain and URL checks share a public feed and never forward targets or session headers', async t => {
    const calls = [];
    t.mock.method(globalThis, 'fetch', async (url, options) => {
        calls.push({ url, options });
        return new Response('bad.example.test\n');
    });
    const hit = await POST(request('https://child.bad.example.test/private?q=unused', { Cookie: 'session=test', 'X-Org-Id': 'test' }));
    assert.equal(hit.status, 200);
    const data = await hit.json();
    assert.equal(data.host, 'child.bad.example.test');
    assert.equal(data.listed, true);
    const miss = await POST(request('good.example.test'));
    assert.equal((await miss.json()).listed, false);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, 'https://hole.cert.pl/domains/v2/domains.txt');
    assert.equal(calls[0].options.headers, undefined);
    assert.equal(calls[0].options.body, undefined);
});

test('a feed failure is unavailable and cannot produce a negative verdict', async t => {
    t.mock.method(globalThis, 'fetch', async () => new Response('Unavailable', { status: 503 }));
    const r = await POST(request('192.0.2.35'));
    assert.equal(r.status, 503);
    assert.equal((await r.json()).listed, undefined);
});

test('malformed, unsupported and oversized inputs return before consulting feeds', async t => {
    t.mock.method(globalThis, 'fetch', () => assert.fail('unexpected upstream call'));
    for (const bad of ['https://user:password@example.com', 'localhost', 'ftp://example.com', '::1', '999.0.0.1']) {
        assert.equal((await POST(request(bad))).status, 400);
    }
    assert.equal((await POST(request('a'.repeat(4096)))).status, 413);
    assert.equal((await POST(request('example.com', { 'Content-Type': 'text/plain' }))).status, 415);
});
