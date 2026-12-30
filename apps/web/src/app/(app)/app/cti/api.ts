// Cyber Threat Intelligence API (prefix /api/v1/cti). Public intelligence is global; nothing here carries tenant data.
import { request, type Schemas } from '@/foundation/api/client';
import { fillPath, queryString, type ApiPath } from '@/foundation/api/paths';

const P = {
    allCves: '/api/v1/cti/vulnerabilities/all-cves', cve: '/api/v1/cti/vulnerabilities/all-cves/{cve_id}',
    kev: '/api/v1/cti/vulnerabilities/known-exploited', vendors: '/api/v1/cti/vulnerabilities/vendors', products: '/api/v1/cti/vulnerabilities/products',
    feedHealth: '/api/v1/cti/sources/feed-health', connections: '/api/v1/cti/sources/connections', licences: '/api/v1/cti/sources/licences',
    connection: '/api/v1/cti/sources/connections/{key}',
} as const satisfies Record<string, ApiPath>;

export type CveItem = Schemas['CveItem'];
export type KevItem = Schemas['KevItem'];
export type ListQuery = { q?: string; severity?: string; vendor?: string; from?: string; to?: string; cursor?: string; limit?: number };

export const ctiApi = {
    allCves: (orgId: string | null, q: ListQuery) => request<Schemas['CveList']>(`${P.allCves}${queryString(q)}`, { orgId }),
    cve: (orgId: string | null, id: string) => request<Schemas['CveDetail']>(fillPath(P.cve, { cve_id: id }), { orgId }),
    kev: (orgId: string | null, q: ListQuery) => request<Schemas['KevList']>(`${P.kev}${queryString(q)}`, { orgId }),
    vendors: (orgId: string | null, q: ListQuery) => request<Schemas['VendorList']>(`${P.vendors}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    products: (orgId: string | null, q: ListQuery) => request<Schemas['ProductList']>(`${P.products}${queryString({ q: q.q, vendor: q.vendor, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    feedHealth: (orgId: string | null) => request<Schemas['FeedHealthList']>(P.feedHealth, { orgId }),
    connections: (orgId: string | null) => request<Schemas['ConnectionList']>(P.connections, { orgId }),
    licences: (orgId: string | null) => request<Schemas['LicenceList']>(P.licences, { orgId }),
    setConnection: (orgId: string | null, key: string, enabled: boolean, reason = '') =>
        request<Schemas['ConnectionItem']>(fillPath(P.connection, { key }), { method: 'PUT', orgId, body: { enabled, reason } }),
};

export const SEVERITY_TONE: Record<string, 'critical' | 'warning' | 'neutral' | 'good'> = {
    critical: 'critical', high: 'critical', medium: 'warning', low: 'neutral', none: 'neutral', unscored: 'neutral',
};
export const SOURCE_TONE: Record<string, 'critical' | 'warning' | 'neutral' | 'good'> = {
    healthy: 'good', stale: 'warning', failed: 'critical', disabled: 'neutral', gated: 'neutral',
};
export const SOURCE_NAME: Record<string, string> = { cve_program: 'CVE Program', nvd: 'NVD', mitre_attack: 'MITRE ATT&CK', infoblox: 'Infoblox', invictus_ir: 'Invictus IR', carpathian: 'Carpathian' };
