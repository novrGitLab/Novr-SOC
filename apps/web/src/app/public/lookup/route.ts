import { boundedText, lookupTarget, reputation } from '@/components/marketing/public-reputation';

export const runtime = 'nodejs';
const headers = { 'Cache-Control': 'no-store' };
const error = (message: string, status: number) => Response.json({ message }, { status, headers });

export async function POST(request: Request) {
    if (request.headers.get('content-type')?.split(';')[0].trim() !== 'application/json') return error('Send JSON.', 415);
    let input;
    try { input = JSON.parse(await boundedText(request.body, 4096)); }
    catch (e) { return e instanceof RangeError ? error('Request too large.', 413) : error('Invalid JSON.', 400); }
    const target = lookupTarget(input?.target);
    if (!target) return error('Enter an IPv4 address, domain or HTTP(S) URL.', 400);
    try { return Response.json(await reputation(target), { headers }); }
    catch { return error('The public feed is temporarily unavailable. Please try again shortly.', 503); }
}
