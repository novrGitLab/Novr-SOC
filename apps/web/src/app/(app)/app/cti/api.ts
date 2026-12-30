// Cyber Threat Intelligence API (prefix /api/v1/cti). Public intelligence is global; nothing here carries tenant data.
import { request, type Schemas } from '@/foundation/api/client';
import { fillPath, queryString, type ApiPath } from '@/foundation/api/paths';

const P = {
    allCves: '/api/v1/cti/vulnerabilities/all-cves', cve: '/api/v1/cti/vulnerabilities/all-cves/{cve_id}',
    kev: '/api/v1/cti/vulnerabilities/known-exploited', vendors: '/api/v1/cti/vulnerabilities/vendors', products: '/api/v1/cti/vulnerabilities/products',
    feedHealth: '/api/v1/cti/sources/feed-health', connections: '/api/v1/cti/sources/connections', licences: '/api/v1/cti/sources/licences',
    connection: '/api/v1/cti/sources/connections/{key}',
    dashboard: '/api/v1/cti/overview/dashboard', trends: '/api/v1/cti/overview/trends', latest: '/api/v1/cti/overview/latest-intelligence',
    assetMatches: '/api/v1/cti/exposure/asset-matches', threatMatches: '/api/v1/cti/exposure/threat-matches', threatMatch: '/api/v1/cti/exposure/threat-matches/{match_id}',
    remediation: '/api/v1/cti/exposure/remediation', finding: '/api/v1/cti/exposure/{finding_id}', imports: '/api/v1/cti/imports', events: '/api/v1/cti/exposure/events',
    advLatest: '/api/v1/cti/advisories/latest', advCritical: '/api/v1/cti/advisories/critical', advMine: '/api/v1/cti/advisories/my-organisation', advDrafts: '/api/v1/cti/advisories/drafts',
    advisories: '/api/v1/cti/advisories', advPublish: '/api/v1/cti/advisories/{advisory_id}/publish', advRetract: '/api/v1/cti/advisories/{advisory_id}/retract',
    advAck: '/api/v1/cti/advisories/{advisory_id}/acknowledge',
    watches: '/api/v1/cti/watchlists/monitored-entities', watchCreate: '/api/v1/cti/watchlists', watch: '/api/v1/cti/watchlists/{watch_id}',
    notifications: '/api/v1/cti/watchlists/notifications', notification: '/api/v1/cti/watchlists/notifications/{notification_id}',
    actors: '/api/v1/cti/threat-actors/directory', profiles: '/api/v1/cti/threat-actors/profiles', relationships: '/api/v1/cti/threat-actors/relationships',
    known: '/api/v1/cti/threat-library/known-threats', campaigns: '/api/v1/cti/threat-library/campaigns', malware: '/api/v1/cti/threat-library/malware',
    entity: '/api/v1/cti/intel/entities/{entity_id}',
    phDomains: '/api/v1/cti/phishing/domains', phUrls: '/api/v1/cti/phishing/urls', phCampaigns: '/api/v1/cti/phishing/campaigns', phSubmissions: '/api/v1/cti/phishing/submissions',
    ips: '/api/v1/cti/ioc/ips', iocDomains: '/api/v1/cti/ioc/domains', hashes: '/api/v1/cti/ioc/hashes', iocUrls: '/api/v1/cti/ioc/urls', lookup: '/api/v1/cti/indicators/lookup',
    matrix: '/api/v1/cti/attack/matrix', techniques: '/api/v1/cti/attack/techniques', mitigations: '/api/v1/cti/attack/mitigations',
    reports: '/api/v1/cti/reports', report: '/api/v1/cti/reports/{report_id}', reportDownload: '/api/v1/cti/reports/{report_id}/download',
    schedules: '/api/v1/cti/reports/schedules', schedule: '/api/v1/cti/reports/schedules/{schedule_id}',
    exports: '/api/v1/cti/exports', exportDownload: '/api/v1/cti/exports/{export_id}/download',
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
    dashboard: (orgId: string | null, days: number) => request<Schemas['DashboardView']>(`${P.dashboard}${queryString({ days })}`, { orgId }),
    trends: (orgId: string | null, days: number) => request<Schemas['TrendsView']>(`${P.trends}${queryString({ days })}`, { orgId }),
    latest: (orgId: string | null, q: ListQuery) => request<Schemas['ChangeList']>(`${P.latest}${queryString({ q: undefined, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    assetMatches: (orgId: string | null, q: ListQuery) => request<Schemas['FindingList']>(`${P.assetMatches}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    threatMatches: (orgId: string | null, q: ListQuery) => request<Schemas['ThreatMatchList']>(`${P.threatMatches}${queryString({ cursor: q.cursor, limit: q.limit })}`, { orgId }),
    updateThreatMatch: (orgId: string | null, id: string, state: 'investigating' | 'dismissed', reason = '') =>
        request<Schemas['ThreatMatchView']>(fillPath(P.threatMatch, { match_id: id }), { method: 'PATCH', orgId, body: { state, reason } }),
    remediation: (orgId: string | null, q: ListQuery) => request<Schemas['FindingList']>(`${P.remediation}${queryString({ cursor: q.cursor, limit: q.limit })}`, { orgId }),
    updateFinding: (orgId: string | null, id: string, revision: number, body: Record<string, unknown>) =>
        request<Schemas['FindingView']>(fillPath(P.finding, { finding_id: id }), { method: 'PATCH', orgId, body, headers: { 'If-Match': String(revision) } }),
    importCsv: (orgId: string | null, externalBatchId: string, content: string, preview: boolean, skipInvalid = false) =>
        request<Schemas['ImportResult']>(P.imports, { method: 'POST', orgId, body: { external_batch_id: externalBatchId, content, preview, skip_invalid: skipInvalid } }),
    advLatest: (orgId: string | null, q: ListQuery) => request<Schemas['CtiAdvisoryList']>(`${P.advLatest}${queryString({ cursor: q.cursor, limit: q.limit })}`, { orgId }),
    advCritical: (orgId: string | null, q: ListQuery) => request<Schemas['CtiAdvisoryList']>(`${P.advCritical}${queryString({ cursor: q.cursor, limit: q.limit })}`, { orgId }),
    advMine: (orgId: string | null, q: ListQuery) => request<Schemas['OrgAdvisoryList']>(`${P.advMine}${queryString({ cursor: q.cursor, limit: q.limit })}`, { orgId }),
    advDrafts: (orgId: string | null, q: ListQuery) => request<Schemas['CtiAdvisoryList']>(`${P.advDrafts}${queryString({ cursor: q.cursor, limit: q.limit })}`, { orgId }),
    advPublish: (orgId: string | null, id: string) => request<Schemas['CtiAdvisoryView']>(fillPath(P.advPublish, { advisory_id: id }), { method: 'POST', orgId }),
    advAck: (orgId: string | null, id: string, assignee: string) => request<Schemas['OrgAdvisoryList']>(fillPath(P.advAck, { advisory_id: id }), { method: 'POST', orgId, body: { assignee } }),
    watches: (orgId: string | null) => request<Schemas['WatchList']>(P.watches, { orgId }),
    createWatch: (orgId: string | null, entityType: string, entityId: string) => request<Schemas['WatchView']>(P.watchCreate, { method: 'POST', orgId, body: { entity_type: entityType, entity_id: entityId } }),
    updateWatch: (orgId: string | null, id: string, body: Record<string, unknown>) => request<Schemas['WatchView']>(fillPath(P.watch, { watch_id: id }), { method: 'PATCH', orgId, body }),
    deleteWatch: (orgId: string | null, id: string) => request<void>(fillPath(P.watch, { watch_id: id }), { method: 'DELETE', orgId }),
    notifications: (orgId: string | null, q: ListQuery) => request<Schemas['CtiNotificationList']>(`${P.notifications}${queryString({ cursor: q.cursor, limit: q.limit })}`, { orgId }),
    updateNotification: (orgId: string | null, id: string, body: Record<string, unknown>) =>
        request<Schemas['CtiNotificationView']>(fillPath(P.notification, { notification_id: id }), { method: 'PATCH', orgId, body }),
    actors: (orgId: string | null, q: ListQuery) => request<Schemas['EntityList']>(`${P.actors}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    profiles: (orgId: string | null, q: ListQuery) => request<Schemas['EntityList']>(`${P.profiles}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    relationships: (orgId: string | null, q: ListQuery) => request<Schemas['RelationList']>(`${P.relationships}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    known: (orgId: string | null, q: ListQuery) => request<Schemas['EntityList']>(`${P.known}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    campaigns: (orgId: string | null, q: ListQuery) => request<Schemas['EntityList']>(`${P.campaigns}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    malware: (orgId: string | null, q: ListQuery) => request<Schemas['EntityList']>(`${P.malware}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    entity: (orgId: string | null, id: string) => request<Schemas['EntityDetail']>(fillPath(P.entity, { entity_id: id }), { orgId }),
    phDomains: (orgId: string | null, q: ListQuery) => request<Schemas['CtiIndicatorList']>(`${P.phDomains}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    phUrls: (orgId: string | null, q: ListQuery) => request<Schemas['CtiIndicatorList']>(`${P.phUrls}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    phCampaigns: (orgId: string | null, q: ListQuery) => request<Schemas['EntityList']>(`${P.phCampaigns}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    phSubmissions: (orgId: string | null, q: ListQuery) => request<Schemas['PhishSubmissionList']>(`${P.phSubmissions}${queryString({ cursor: q.cursor, limit: q.limit })}`, { orgId }),
    submitPhish: (orgId: string | null, url: string, note: string) => request<Schemas['PhishSubmission']>(P.phSubmissions, { method: 'POST', orgId, body: { url, note } }),
    ips: (orgId: string | null, q: ListQuery) => request<Schemas['CtiIndicatorList']>(`${P.ips}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    iocDomains: (orgId: string | null, q: ListQuery) => request<Schemas['CtiIndicatorList']>(`${P.iocDomains}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    hashes: (orgId: string | null, q: ListQuery) => request<Schemas['CtiIndicatorList']>(`${P.hashes}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    iocUrls: (orgId: string | null, q: ListQuery) => request<Schemas['CtiIndicatorList']>(`${P.iocUrls}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    lookup: (orgId: string | null, values: string[]) => request<Schemas['LookupResponse']>(P.lookup, { method: 'POST', orgId, body: { values } }),
    matrix: (orgId: string | null, domain: string) => request<Schemas['MatrixView']>(`${P.matrix}${queryString({ domain })}`, { orgId }),
    techniques: (orgId: string | null, q: ListQuery) => request<Schemas['EntityList']>(`${P.techniques}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    mitigations: (orgId: string | null, q: ListQuery) => request<Schemas['EntityList']>(`${P.mitigations}${queryString({ q: q.q, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    reports: (orgId: string | null, kind: 'brief' | 'report', q: ListQuery) => request<Schemas['CtiReportList']>(`${P.reports}${queryString({ kind, cursor: q.cursor, limit: q.limit })}`, { orgId }),
    report: (orgId: string | null, id: string) => request<Schemas['CtiReportView']>(fillPath(P.report, { report_id: id }), { orgId }),
    createReport: (orgId: string | null, kind: 'brief' | 'report', days: number) => request<Schemas['CtiJob']>(P.reports, { method: 'POST', orgId, body: { kind, days } }),
    schedules: (orgId: string | null) => request<Schemas['CtiScheduleList']>(P.schedules, { orgId }),
    createSchedule: (orgId: string | null, kind: string, cadence: string) => request<Schemas['CtiScheduleView']>(P.schedules, { method: 'POST', orgId, body: { kind, cadence } }),
    updateSchedule: (orgId: string | null, id: string, paused: boolean) => request<Schemas['CtiScheduleView']>(fillPath(P.schedule, { schedule_id: id }), { method: 'PATCH', orgId, body: { paused } }),
    exports: (orgId: string | null, q: ListQuery) => request<Schemas['CtiExportList']>(`${P.exports}${queryString({ cursor: q.cursor, limit: q.limit })}`, { orgId }),
    createExport: (orgId: string | null, dataset: string) => request<Schemas['CtiJob']>(P.exports, { method: 'POST', orgId, body: { dataset } }),
    reportDownloadPath: (id: string) => fillPath(P.reportDownload, { report_id: id }),
    exportDownloadPath: (id: string) => fillPath(P.exportDownload, { export_id: id }),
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
