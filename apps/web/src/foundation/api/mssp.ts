// MSSP operations APIs (migration 0025): rule catalogue, suppressions, client overview, integrations, credential vault,
// Threat Insights overview, Email Security events and checks, Brand audit. Every call goes through the same-origin API
// client; permissions are enforced by the API.
import { request, type Schemas } from './client';

type Org = string | null | undefined;
const enc = encodeURIComponent;

export const msspApi = {
    rules: (orgId: Org) => request<Schemas['RuleCatalogue']>('/api/v1/mssp/rules', { orgId }),
    putRule: (orgId: Org, ruleId: string, body: Schemas['RulePolicyUpsert']) =>
        request<Schemas['RuleCatalogue']>(`/api/v1/mssp/rules/${enc(ruleId)}`, { method: 'PUT', body, orgId }),
    deleteRule: (orgId: Org, ruleId: string) => request<Schemas['RuleCatalogue']>(`/api/v1/mssp/rules/${enc(ruleId)}`, { method: 'DELETE', orgId }),
    suppressions: (orgId: Org) => request<Schemas['SuppressionList']>('/api/v1/mssp/suppressions', { orgId }),
    suppress: (orgId: Org, body: Schemas['SuppressionCreate']) =>
        request<Schemas['SuppressionView']>('/api/v1/mssp/suppressions', { method: 'POST', body, orgId }),
    revokeSuppression: (orgId: Org, id: string) =>
        request<Schemas['SuppressionView']>(`/api/v1/mssp/suppressions/${enc(id)}/revoke`, { method: 'POST', body: {}, orgId }),
    clientOverview: (orgId: Org) => request<Schemas['ClientOverview']>('/api/v1/mssp/client-overview', { orgId }),

    integrations: (orgId: Org) => request<Schemas['IntegrationList']>('/api/v1/integrations', { orgId }),
    addConnector: (orgId: Org, body: Schemas['ConnectorCreate']) =>
        request<Schemas['IntegrationItem']>('/api/v1/integrations/connectors', { method: 'POST', body, orgId }),
    testConnector: (orgId: Org, id: string) =>
        request<Schemas['ConnectorTestResult']>(`/api/v1/integrations/connectors/${enc(id)}/test`, { method: 'POST', body: {}, orgId }),
    disconnect: (orgId: Org, id: string) =>
        request<Schemas['IntegrationList']>(`/api/v1/integrations/connectors/${enc(id)}/disconnect`, { method: 'POST', body: {}, orgId }),

    credentials: (orgId: Org) => request<Schemas['CredentialList']>('/api/v1/vault/credentials', { orgId }),
    addCredential: (orgId: Org, body: Schemas['CredentialCreate']) =>
        request<Schemas['CredentialView']>('/api/v1/vault/credentials', { method: 'POST', body, orgId }),
    rotateCredential: (orgId: Org, id: string, secret: string) =>
        request<Schemas['CredentialView']>(`/api/v1/vault/credentials/${enc(id)}/rotate`, { method: 'POST', body: { secret }, orgId }),
    revokeCredential: (orgId: Org, id: string) =>
        request<Schemas['CredentialView']>(`/api/v1/vault/credentials/${enc(id)}/revoke`, { method: 'POST', body: {}, orgId }),

    threatOverview: (orgId: Org, days: number) => request<Schemas['ThreatOverview']>(`/api/v1/insights/overview?days=${days}`, { orgId }),

    emailEvents: (orgId: Org) => request<Schemas['EmailEventList']>('/api/v1/protection/email/events', { orgId }),
    triageEmail: (orgId: Org, id: string, body: Schemas['EmailEventTriage']) =>
        request<Schemas['EmailEventView']>(`/api/v1/protection/email/events/${enc(id)}/triage`, { method: 'POST', body, orgId }),
    emailCase: (orgId: Org, id: string) =>
        request<{ case_id: string }>(`/api/v1/protection/email/events/${enc(id)}/case`, { method: 'POST', body: {}, orgId }),
    emailInvestigations: (orgId: Org) => request<Schemas['EmailInvestigationList']>('/api/v1/protection/email/investigations', { orgId }),
    emailInvestigation: (orgId: Org, id: string) => request<Schemas['EmailInvestigationDetail']>(`/api/v1/protection/email/investigations/${enc(id)}`, { orgId }),
    investigationCase: (orgId: Org, id: string) =>
        request<{ case_id: string }>(`/api/v1/protection/email/investigations/${enc(id)}/case`, { method: 'POST', body: {}, orgId }),
    investigationStatus: (orgId: Org, id: string, body: Schemas['InvestigationStatusSet']) =>
        request<Schemas['EmailInvestigation']>(`/api/v1/protection/email/investigations/${enc(id)}/status`, { method: 'POST', body, orgId }),
    checkDomain: (orgId: Org, id: string) =>
        request<Schemas['EmailDomainCheck']>(`/api/v1/protection/email/domains/${enc(id)}/check`, { method: 'POST', body: {}, orgId }),
    lastCheck: (orgId: Org, id: string) => request<Schemas['EmailDomainCheck']>(`/api/v1/protection/email/domains/${enc(id)}/check`, { orgId }),
    brandAudit: (orgId: Org) => request<Schemas['BrandAuditReport']>('/api/v1/protection/brand/audit', { orgId }),
};

export const STAFF_ROLES = new Set(['super_admin', 'soc_manager', 'analyst']);
