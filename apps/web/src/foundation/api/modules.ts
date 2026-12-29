// Typed clients for the consolidated modules. Every path is checked against the generated OpenAPI (`satisfies`),
// so API drift breaks `npm run typecheck`. The API enforces every permission; the UI only reflects the answer.
import { request, type Schemas } from './client';
import { fillPath, queryString, type ApiPath } from './paths';

type O = string | null;
const get = <T,>(path: string, orgId: O) => request<T>(path, { orgId });
const post = <T,>(path: string, orgId: O, body: unknown = {}) => request<T>(path, { method: 'POST', orgId, body });
const put = <T,>(path: string, orgId: O, body: unknown) => request<T>(path, { method: 'PUT', orgId, body });
const patch = <T,>(path: string, orgId: O, body: unknown) => request<T>(path, { method: 'PATCH', orgId, body });
const del = <T,>(path: string, orgId: O) => request<T>(path, { method: 'DELETE', orgId });

const P = {
    posture: '/api/v1/posture/overview', assessment: '/api/v1/posture/assessment',
    assets: '/api/v1/assets', asset: '/api/v1/assets/{asset_id}', merge: '/api/v1/assets/{asset_id}/merge', retire: '/api/v1/assets/{asset_id}/retire',
    syncWazuh: '/api/v1/assets/sync/wazuh', syncRuns: '/api/v1/assets/sync-runs', conflicts: '/api/v1/assets/conflicts', conflictResolve: '/api/v1/assets/conflicts/{conflict_id}/resolve',
    slaPolicies: '/api/v1/secops/sla/policies', slaStatus: '/api/v1/secops/sla/status', slaPerf: '/api/v1/secops/sla/performance',
    slaEscalate: '/api/v1/secops/sla/escalate', handoverDraft: '/api/v1/secops/handovers/draft', handovers: '/api/v1/secops/handovers',
    handoverAck: '/api/v1/secops/handovers/{handover_id}/acknowledge', notifications: '/api/v1/secops/notifications',
    notificationsRead: '/api/v1/secops/notifications/read',
    playbooks: '/api/v1/soar/playbooks', versions: '/api/v1/soar/playbooks/{name}/versions', validate: '/api/v1/soar/playbooks/{playbook_id}/validate',
    submit: '/api/v1/soar/playbooks/{playbook_id}/submit', review: '/api/v1/soar/playbooks/{playbook_id}/review',
    retirePb: '/api/v1/soar/playbooks/{playbook_id}/retire', operations: '/api/v1/soar/operations', aiActivity: '/api/v1/soar/ai-activity',
    estop: '/api/v1/soar/emergency-stop',
    findings: '/api/v1/vms/findings', finding: '/api/v1/vms/findings/{finding_id}', transition: '/api/v1/vms/findings/{finding_id}/transition',
    retest: '/api/v1/vms/findings/{finding_id}/retest', remediation: '/api/v1/vms/remediation', task: '/api/v1/vms/remediation/{task_id}',
    risk: '/api/v1/vms/risk', services: '/api/v1/vms/services', vmsAudit: '/api/v1/vms/audit', schedules: '/api/v1/vms/schedules',
    schedule: '/api/v1/vms/schedules/{schedule_id}', vmsReport: '/api/v1/vms/report', vmsStatus: '/api/v1/vms/status', scopes: '/api/v1/vms/scopes',
    scans: '/api/v1/vms/scans', scanCancel: '/api/v1/vms/scans/{scan_id}/cancel', scanRetry: '/api/v1/vms/scans/{scan_id}/retry',
    actors: '/api/v1/insights/actors', actor: '/api/v1/insights/actors/{actor_id}', actorLinks: '/api/v1/insights/actors/{actor_id}/links',
    cves: '/api/v1/insights/cves', cveImport: '/api/v1/insights/cves/import', cveStix: '/api/v1/insights/cves/import-stix',
    actorStix: '/api/v1/insights/actors/import-stix', advisories: '/api/v1/insights/advisories', advisory: '/api/v1/insights/advisories/{advisory_id}',
    advisoryLinks: '/api/v1/insights/advisories/{advisory_id}/links', advisoryLink: '/api/v1/insights/advisories/{advisory_id}/links/{link_id}',
    advisoryRevisions: '/api/v1/insights/advisories/{advisory_id}/revisions', advisoryStix: '/api/v1/insights/advisories/import-stix',
    tiSources: '/api/v1/insights/sources', tiSource: '/api/v1/insights/sources/{source_id}', tiSourceRetry: '/api/v1/insights/sources/{source_id}/retry',
    tiSourceRuns: '/api/v1/insights/sources/{source_id}/runs',
    snapshots: '/api/v1/insights/snapshots',
    findingExplain: '/api/v1/nhai/finding-explanations', assetSummary: '/api/v1/nhai/asset-summaries',
    cniiOverview: '/api/v1/cnii/overview', cniiAuth: '/api/v1/cnii/authorizations', cniiRevoke: '/api/v1/cnii/authorizations/{authorization_id}/revoke',
    cniiAssets: '/api/v1/cnii/monitored-assets', cniiStatus: '/api/v1/cnii/monitored-assets/{monitored_id}/status',
    cniiSchedule: '/api/v1/cnii/monitored-assets/{monitored_id}/schedule', cniiChecks: '/api/v1/cnii/monitored-assets/{monitored_id}/checks',
    plans: '/api/v1/continuity/plans', planTested: '/api/v1/continuity/plans/{plan_id}/tested', requests: '/api/v1/continuity/requests',
    requestOne: '/api/v1/continuity/requests/{request_id}', decision: '/api/v1/continuity/requests/{request_id}/decision',
    progress: '/api/v1/continuity/requests/{request_id}/progress', verify: '/api/v1/continuity/requests/{request_id}/verify',
    contOverview: '/api/v1/continuity/overview',
    convs: '/api/v1/chat/conversations', conv: '/api/v1/chat/conversations/{conversation_id}', ask: '/api/v1/chat/conversations/{conversation_id}/messages',
    billing: '/api/v1/admin/billing', plansAdmin: '/api/v1/admin/billing/plans', planAdmin: '/api/v1/admin/billing/plans/{plan_id}',
    subs: '/api/v1/admin/billing/subscriptions', exports: '/api/v1/admin/exports', exportRevoke: '/api/v1/admin/exports/{export_id}/revoke',
    teams: '/api/v1/admin/teams', teamMembers: '/api/v1/admin/teams/{team_id}/members', teamMember: '/api/v1/admin/teams/{team_id}/members/{user_id}',
    memberships: '/api/v1/admin/users/{user_id}/memberships', membership: '/api/v1/admin/users/{user_id}/memberships/{org_id}',
    analytics: '/api/v1/admin/analytics', health: '/api/v1/admin/health', quarantine: '/api/v1/admin/wazuh/quarantine', onboarding: '/api/v1/admin/onboarding',
    audit: '/api/v1/audit/events', mappings: '/api/v1/endpoints/group-mappings', mapping: '/api/v1/endpoints/group-mappings/{mapping_id}',
    orgs: '/api/v1/admin/organizations', orgDirectory: '/api/v1/admin/organizations/directory', org: '/api/v1/admin/organizations/{org_id}',
    orgStatus: '/api/v1/admin/organizations/{org_id}/status', userSearch: '/api/v1/admin/users/search', orgUsers: '/api/v1/admin/users',
    identities: '/api/v1/admin/service-identities', identityRevoke: '/api/v1/admin/service-identities/{identity_id}/revoke',
    sources: '/api/v1/log-sources', source: '/api/v1/log-sources/{source_id}', sourceRetire: '/api/v1/log-sources/{source_id}/retire',
    sourceReassign: '/api/v1/log-sources/{source_id}/reassign', alerts: '/api/v1/soc/alerts', sites: '/api/v1/sites',
    soarPolicy: '/api/v1/soar/policy', endpoints: '/api/v1/endpoints',
    vmsPolicy: '/api/v1/vms/policy', vmsAuthorization: '/api/v1/vms/authorization', vmsAgreement: '/api/v1/vms/agreement', vmsAssessments: '/api/v1/vms/assessments', enrollments: '/api/v1/vms/enrollments', enrollEvaluate: '/api/v1/vms/enrollments/evaluate',
    enrollExclusion: '/api/v1/vms/enrollments/{asset_id}/exclusion', caseAssist: '/api/v1/nhai/case-assistance',
    cmdScope: '/api/v1/command/scope', cmdOverview: '/api/v1/command/overview', cmdView: '/api/v1/command/views/{view}',
    cmdExport: '/api/v1/command/views/{view}/export',
    orgPortal: '/api/v1/admin/organizations/{org_id}/portal', orgLogo: '/api/v1/admin/organizations/{org_id}/logo',
    orgInvites: '/api/v1/admin/organizations/{org_id}/invitations',
    orgInviteRevoke: '/api/v1/admin/organizations/{org_id}/invitations/{invitation_id}/revoke',
    orgAgentGroup: '/api/v1/admin/organizations/{org_id}/agent-group', sourceVerify: '/api/v1/log-sources/{source_id}/verify',
    onboardingStatus: '/api/v1/onboarding/status', onboardingInstaller: '/api/v1/onboarding/installer',
    deviceRequests: '/api/v1/vms/device-requests',
    deviceLinks: '/api/v1/onboarding/device-links',
    onboardingTickets: '/api/v1/onboarding/tickets', onboardingTicketRevoke: '/api/v1/onboarding/tickets/{ticket_id}/revoke',
} as const satisfies Record<string, ApiPath>;

export const exportDownloadPath = (id: string) => `/api/v1/admin/exports/${encodeURIComponent(id)}/download`;

export const postureApi = {
    overview: (o: O) => get<Schemas['ExecutiveOverview']>(P.posture, o),
    assessment: (o: O) => get<Schemas['PostureAssessment']>(P.assessment, o),
};

export const assetsApi = {
    list: (o: O, q: Record<string, string | number | undefined>) => get<Schemas['AssetList']>(P.assets + queryString(q), o),
    get: (o: O, id: string) => get<Schemas['AssetDetail']>(fillPath(P.asset, { asset_id: id }), o),
    create: (o: O, body: Schemas['AssetCreate']) => post<Schemas['AssetSummary']>(P.assets, o, body),
    update: (o: O, id: string, body: Schemas['AssetUpdate']) => patch<Schemas['AssetSummary']>(fillPath(P.asset, { asset_id: id }), o, body),
    merge: (o: O, id: string, body: Schemas['AssetMerge']) => post<Schemas['AssetSummary']>(fillPath(P.merge, { asset_id: id }), o, body),
    retire: (o: O, id: string, reason: string) => post<Schemas['AssetSummary']>(fillPath(P.retire, { asset_id: id }), o, { reason }),
    syncWazuh: (o: O) => post<Schemas['SyncRunView']>(P.syncWazuh, o),
    syncRuns: (o: O) => get<Schemas['SyncRunList']>(P.syncRuns, o),
    conflicts: (o: O, status = 'open') => get<Schemas['ConflictList']>(P.conflicts + queryString({ status }), o),
    resolveConflict: (o: O, id: string, body: Schemas['ConflictResolve']) => post<Schemas['ConflictView']>(fillPath(P.conflictResolve, { conflict_id: id }), o, body),
    summarize: (o: O, id: string) => post<Schemas['NhaiJob']>(P.assetSummary, o, { asset_id: id }),
};

export const secopsApi = {
    policies: (o: O) => get<Schemas['SlaPolicyList']>(P.slaPolicies, o),
    setPolicies: (o: O, body: Schemas['SlaPolicySet']) => put<Schemas['SlaPolicyList']>(P.slaPolicies, o, body),
    status: (o: O) => get<Schemas['SlaStatus']>(P.slaStatus, o),
    performance: (o: O, days: number) => get<Schemas['SlaPerformance']>(P.slaPerf + queryString({ days }), o),
    escalate: (o: O) => post<Schemas['EscalationResult']>(P.slaEscalate, o),
    draft: (o: O) => get<Schemas['HandoverDraft']>(P.handoverDraft, o),
    handovers: (o: O) => get<Schemas['HandoverList']>(P.handovers, o),
    submit: (o: O, body: Schemas['HandoverCreate']) => post<Schemas['HandoverView']>(P.handovers, o, body),
    acknowledge: (o: O, id: string, note: string) => post<Schemas['HandoverView']>(fillPath(P.handoverAck, { handover_id: id }), o, { note }),
    notifications: (o: O) => get<Schemas['NotificationList']>(P.notifications, o),
    markRead: (o: O) => post<Schemas['NotificationList']>(P.notificationsRead, o),
};

export const playbookApi = {
    list: (o: O) => get<Schemas['PlaybookList']>(P.playbooks, o),
    versions: (o: O, name: string) => get<Schemas['PlaybookVersionList']>(fillPath(P.versions, { name }), o),
    create: (o: O, body: Schemas['PlaybookCreate']) => post<Schemas['PlaybookView']>(P.playbooks, o, body),
    validate: (o: O, id: string) => post<Schemas['PlaybookView']>(fillPath(P.validate, { playbook_id: id }), o),
    submit: (o: O, id: string) => post<Schemas['PlaybookView']>(fillPath(P.submit, { playbook_id: id }), o),
    review: (o: O, id: string, body: Schemas['PlaybookReview']) => post<Schemas['PlaybookView']>(fillPath(P.review, { playbook_id: id }), o, body),
    retire: (o: O, id: string) => post<Schemas['PlaybookView']>(fillPath(P.retirePb, { playbook_id: id }), o),
    operations: (o: O) => get<Schemas['SoarOperations']>(P.operations, o),
    aiActivity: (o: O, kind?: string) => get<Schemas['AiActivityList']>(P.aiActivity + queryString({ kind, limit: 200 }), o),
    emergencyStop: (o: O, active: boolean, reason: string) => post<Schemas['SoarPolicyView']>(P.estop, o, { active, reason }),
};

export const vmsxApi = {
    findings: (o: O, q: Record<string, string | number | undefined>) => get<Schemas['VmsFindingList']>(P.findings + queryString(q), o),
    finding: (o: O, id: string) => get<Schemas['VmsFindingDetail']>(fillPath(P.finding, { finding_id: id }), o),
    transition: (o: O, id: string, to: string, reason: string) =>
        post<Schemas['VmsFindingView']>(fillPath(P.transition, { finding_id: id }), o, { finding_id: id, to_status: to, reason }),
    retest: (o: O, id: string, note: string) => post<Schemas['VerificationRequestView']>(fillPath(P.retest, { finding_id: id }), o, { note }),
    explain: (o: O, id: string) => post<Schemas['NhaiJob']>(P.findingExplain, o, { finding_id: id }),
    remediation: (o: O, q: Record<string, string | undefined> = {}) => get<Schemas['RemediationTaskList']>(P.remediation + queryString(q), o),
    updateTask: (o: O, id: string, body: Schemas['RemediationTaskUpdate']) => patch<Schemas['RemediationTaskView']>(fillPath(P.task, { task_id: id }), o, body),
    risk: (o: O) => get<Schemas['VmsRiskOverview']>(P.risk, o),
    services: (o: O) => get<Schemas['ServiceList']>(P.services, o),
    audit: (o: O) => get<Schemas['AuditEventList']>(P.vmsAudit, o),
    schedules: (o: O) => get<Schemas['VmsScheduleList']>(P.schedules, o),
    createSchedule: (o: O, body: Schemas['VmsScheduleCreate']) => post<Schemas['VmsScheduleView']>(P.schedules, o, body),
    toggleSchedule: (o: O, id: string, enabled: boolean) => patch<Schemas['VmsScheduleView']>(fillPath(P.schedule, { schedule_id: id }), o, { enabled }),
    report: (o: O) => get<Schemas['VmsReport']>(P.vmsReport, o),
    status: (o: O) => get<Schemas['VmsStatus']>(P.vmsStatus, o),
    scopes: (o: O) => get<Schemas['VmsScopeList']>(P.scopes, o),
    createScope: (o: O, body: Schemas['VmsScopeCreate']) => post<Schemas['VmsScopeView']>(P.scopes, o, body),
    scans: (o: O) => get<Schemas['VmsScanList']>(P.scans, o),
    cancelScan: (o: O, id: string, reason: string) =>
        post<Schemas['VmsScanView']>(fillPath(P.scanCancel, { scan_id: id }), o, { reason } satisfies Schemas['VmsScanCancel']),
    retryScan: (o: O, id: string) => post<Schemas['VmsScanView']>(fillPath(P.scanRetry, { scan_id: id }), o),
    createScan: (o: O, body: Schemas['VmsScanCreate']) => post<Schemas['VmsScanView']>(P.scans, o, body),
    policy: (o: O) => get<Schemas['VmsScanPolicy']>(P.vmsPolicy, o),
    grantAuthorization: (o: O, body: Schemas['VmsAuthorizationGrant']) => post<Schemas['VmsScanPolicy']>(P.vmsAuthorization, o, body),
    revokeAuthorization: (o: O) => del<Schemas['VmsScanPolicy']>(P.vmsAuthorization, o),
    agreement: (o: O) => get<Schemas['ScanAgreementView']>(P.vmsAgreement, o),
    acceptAgreement: (o: O, body: Schemas['ScanAgreementAccept']) => post<Schemas['ScanAgreementView']>(P.vmsAgreement, o, body),
    withdrawAgreement: (o: O) => del<Schemas['ScanAgreementView']>(P.vmsAgreement, o),
    createAssessment: (o: O, body: Schemas['VmsAssessmentCreate']) => post<Schemas['VmsAssessmentResult']>(P.vmsAssessments, o, body),
    savePolicy: (o: O, body: Schemas['VmsScanPolicyUpdate']) => put<Schemas['VmsScanPolicy']>(P.vmsPolicy, o, body),
    enrollments: (o: O, status?: string) => get<Schemas['VmsEnrollmentList']>(P.enrollments + queryString({ status }), o),
    evaluate: (o: O) => post<Schemas['VmsEnrollmentEvaluation']>(P.enrollEvaluate, o),
    exclude: (o: O, assetId: string, excluded: boolean, reason: string) =>
        post<Schemas['VmsEnrollmentView']>(fillPath(P.enrollExclusion, { asset_id: assetId }), o, { excluded, reason }),
};

const V = {
    profiles: '/api/v1/vlm/profiles', plan: '/api/v1/vlm/scans/plan', runCreate: '/api/v1/vlm/scans', runs: '/api/v1/vlm/runs',
    run: '/api/v1/vlm/runs/{run_id}', runCancel: '/api/v1/vlm/runs/{run_id}/cancel', discovered: '/api/v1/vlm/discovered', engines: '/api/v1/vlm/engines',
    finding: '/api/v1/vlm/findings/{finding_id}', risk: '/api/v1/vlm/risk', riskRefresh: '/api/v1/vlm/risk/refresh',
    board: '/api/v1/vlm/remediation/board', assign: '/api/v1/vlm/findings/{finding_id}/assign', approval: '/api/v1/vlm/findings/{finding_id}/approval',
    approvalDecision: '/api/v1/vlm/findings/{finding_id}/approval/decision', fix: '/api/v1/vlm/findings/{finding_id}/fix',
    acceptances: '/api/v1/vlm/acceptances', acceptance: '/api/v1/vlm/findings/{finding_id}/acceptance',
    acceptanceDecision: '/api/v1/vlm/acceptances/{acceptance_id}/decision', acceptanceRevoke: '/api/v1/vlm/acceptances/{acceptance_id}/revoke',
    bindings: '/api/v1/vlm/vault/bindings', bind: '/api/v1/vlm/vault/credentials/{cred_id}/bindings', unbind: '/api/v1/vlm/vault/credentials/{cred_id}/bindings/{scope_id}',
    overview: '/api/v1/vlm/overview', asset: '/api/v1/vlm/assets/{asset_id}', report: '/api/v1/vlm/report', audit: '/api/v1/vlm/audit',
} as const satisfies Record<string, ApiPath>;

/** Vulnerability Lifecycle Management: guided scans, explained risk, remediation approvals, engines. The API enforces every permission. */
export const vlmApi = {
    overview: (o: O) => get<Schemas['VlmOverview']>(V.overview, o),
    profiles: (o: O) => get<Schemas['ScanProfileList']>(V.profiles, o),
    plan: (o: O, body: Schemas['ScanPlanRequest']) => post<Schemas['ScanPlan']>(V.plan, o, body),
    createRun: (o: O, body: Schemas['ScanRunCreate']) => post<Schemas['ScanRunView']>(V.runCreate, o, body),
    runs: (o: O) => get<Schemas['ScanRunList']>(V.runs, o),
    run: (o: O, id: string) => get<Schemas['ScanRunView']>(fillPath(V.run, { run_id: id }), o),
    cancelRun: (o: O, id: string) => post<Schemas['ScanRunView']>(fillPath(V.runCancel, { run_id: id }), o),
    discovered: (o: O, decision?: string) => get<Schemas['DiscoveredHostList']>(V.discovered + queryString({ decision }), o),
    engines: (o: O) => get<Schemas['EngineMatrix']>(V.engines, o),
    finding: (o: O, id: string) => get<Schemas['VlmFindingDetail']>(fillPath(V.finding, { finding_id: id }), o),
    risk: (o: O) => get<Schemas['RiskIntelOverview']>(V.risk, o),
    refreshRisk: (o: O) => post<Schemas['RiskRefreshResult']>(V.riskRefresh, o),
    board: (o: O, stage?: string) => get<Schemas['RemediationBoard']>(V.board + queryString({ stage }), o),
    assign: (o: O, id: string, body: Schemas['RemediationAssign']) => post<unknown>(fillPath(V.assign, { finding_id: id }), o, body),
    requestApproval: (o: O, id: string, note: string) => post<unknown>(fillPath(V.approval, { finding_id: id }), o, { note }),
    decideApproval: (o: O, id: string, approve: boolean, note: string) => post<unknown>(fillPath(V.approvalDecision, { finding_id: id }), o, { approve, note }),
    reportFix: (o: O, id: string, note: string) => post<unknown>(fillPath(V.fix, { finding_id: id }), o, { note }),
    acceptances: (o: O, state?: string) => get<Schemas['RiskAcceptanceView'][]>(V.acceptances + queryString({ state }), o),
    requestAcceptance: (o: O, id: string, body: Schemas['RiskAcceptanceRequest']) => post<Schemas['RiskAcceptanceView']>(fillPath(V.acceptance, { finding_id: id }), o, body),
    decideAcceptance: (o: O, id: string, approve: boolean, note: string) => post<Schemas['RiskAcceptanceView']>(fillPath(V.acceptanceDecision, { acceptance_id: id }), o, { approve, note }),
    revokeAcceptance: (o: O, id: string, note: string) => post<Schemas['RiskAcceptanceView']>(fillPath(V.acceptanceRevoke, { acceptance_id: id }), o, { approve: false, note }),
    bindings: (o: O) => get<Schemas['CredentialBindingList']>(V.bindings, o),
    bind: (o: O, credId: string, scopeId: string) => post<Schemas['CredentialBindingView']>(fillPath(V.bind, { cred_id: credId }), o, { scope_id: scopeId }),
    unbind: (o: O, credId: string, scopeId: string) => del<unknown>(fillPath(V.unbind, { cred_id: credId, scope_id: scopeId }), o),
    asset: (o: O, id: string) => get<Schemas['AssetVlmDetail']>(fillPath(V.asset, { asset_id: id }), o),
    report: (o: O, windowDays = 30) => get<Schemas['VlmReport']>(V.report + queryString({ window_days: windowDays }), o),
    audit: (o: O) => get<Schemas['VlmAuditList']>(V.audit, o),
};

export type CommandView = Schemas['CommandList']['view'];
export type CommandQuery = { org?: string; q?: string; severity?: string; status?: string; since_hours?: number; sort?: 'recent' | 'severity'; limit?: number };

/** Command Center: platform-wide views. The scope comes from the signed-in person's role and home organization, so no
 *  organization header is sent; the API reads each organization under its own access rules. */
export const commandApi = {
    scope: () => get<Schemas['CommandScope']>(P.cmdScope, null),
    overview: (org?: string) => get<Schemas['CommandOverview']>(P.cmdOverview + queryString({ org }), null),
    view: (view: CommandView, q: CommandQuery) => get<Schemas['CommandList']>(fillPath(P.cmdView, { view }) + queryString(q), null),
    exportPath: (view: CommandView, q: CommandQuery) => fillPath(P.cmdExport, { view }) + queryString({ ...q, limit: undefined }),
};

export const intelApi = {
    actors: (o: O, q: Record<string, string | undefined> = {}) => get<Schemas['ThreatActorList']>(P.actors + queryString(q), o),
    createActor: (o: O, body: Schemas['ThreatActorCreate']) => post<Schemas['ThreatActorView']>(P.actors, o, body),
    updateActor: (o: O, id: string, body: Schemas['ThreatActorCreate']) => put<Schemas['ThreatActorView']>(fillPath(P.actor, { actor_id: id }), o, body),
    link: (o: O, id: string, body: Schemas['ActorLinkCreate']) => post<Schemas['ThreatActorView']>(fillPath(P.actorLinks, { actor_id: id }), o, body),
    cves: (o: O, q: Record<string, string | undefined> = {}) => get<Schemas['CveIntelList']>(P.cves + queryString(q), o),
    importCves: (o: O, body: Schemas['CveImport']) => post<Schemas['CveImportResult']>(P.cveImport, o, body),
    importStix: (o: O) => post<Schemas['CveImportResult']>(P.cveStix, o),
    snapshots: (o: O, subject?: string) => get<Schemas['SnapshotList']>(P.snapshots + queryString({ subject }), o),
    snapshot: (o: O, body: Schemas['SnapshotCreate']) => post<Schemas['SnapshotView']>(P.snapshots, o, body),
    actor: (o: O, id: string) => get<Schemas['ActorDetail']>(fillPath(P.actor, { actor_id: id }), o),
    importActorsStix: (o: O, body: Schemas['StixDerivedImport']) => post<Schemas['StixDerivedResult']>(P.actorStix, o, body),
    advisories: (o: O, q: Record<string, string | undefined> = {}) => get<Schemas['AdvisoryList']>(P.advisories + queryString(q), o),
    advisory: (o: O, id: string) => get<Schemas['AdvisoryView']>(fillPath(P.advisory, { advisory_id: id }), o),
    createAdvisory: (o: O, body: Schemas['AdvisoryUpsert']) => post<Schemas['AdvisoryView']>(P.advisories, o, body),
    updateAdvisory: (o: O, id: string, body: Schemas['AdvisoryUpsert']) => put<Schemas['AdvisoryView']>(fillPath(P.advisory, { advisory_id: id }), o, body),
    linkAdvisory: (o: O, id: string, body: Schemas['AdvisoryLinkCreate']) => post<Schemas['AdvisoryView']>(fillPath(P.advisoryLinks, { advisory_id: id }), o, body),
    unlinkAdvisory: (o: O, id: string, linkId: string) => del<Schemas['AdvisoryView']>(fillPath(P.advisoryLink, { advisory_id: id, link_id: linkId }), o),
    advisoryRevisions: (o: O, id: string) => get<Schemas['RevisionList']>(fillPath(P.advisoryRevisions, { advisory_id: id }), o),
    importAdvisoriesStix: (o: O, body: Schemas['StixDerivedImport']) => post<Schemas['StixDerivedResult']>(P.advisoryStix, o, body),
    sources: (o: O) => get<Schemas['SourceList']>(P.tiSources, o),
    createSource: (o: O, body: Schemas['SourceUpsert']) => post<Schemas['SourceView']>(P.tiSources, o, body),
    updateSource: (o: O, id: string, body: Schemas['SourceUpsert']) => put<Schemas['SourceView']>(fillPath(P.tiSource, { source_id: id }), o, body),
    retrySource: (o: O, id: string) => post<Schemas['SourceView']>(fillPath(P.tiSourceRetry, { source_id: id }), o),
    sourceRuns: (o: O, id: string) => get<Schemas['SourceRunsView']>(fillPath(P.tiSourceRuns, { source_id: id }), o),
};

export const cniiApi = {
    overview: (o: O) => get<Schemas['CniiOverview']>(P.cniiOverview, o),
    authorizations: (o: O) => get<Schemas['CniiAuthorizationList']>(P.cniiAuth, o),
    createAuthorization: (o: O, body: Schemas['CniiAuthorizationCreate']) => post<Schemas['CniiAuthorizationView']>(P.cniiAuth, o, body),
    revoke: (o: O, id: string, reason: string) => post<Schemas['CniiAuthorizationView']>(fillPath(P.cniiRevoke, { authorization_id: id }), o, { reason }),
    monitored: (o: O) => get<Schemas['CniiMonitoredAssetList']>(P.cniiAssets, o),
    designate: (o: O, body: Schemas['CniiMonitoredAssetCreate']) => post<Schemas['CniiMonitoredAssetView']>(P.cniiAssets, o, body),
    setStatus: (o: O, id: string, status: 'active' | 'suspended', reason: string) =>
        post<Schemas['CniiMonitoredAssetView']>(fillPath(P.cniiStatus, { monitored_id: id }), o, { status, reason }),
    setSchedule: (o: O, id: string, body: Schemas['CniiScheduleSet']) => put<Schemas['CniiMonitoredAssetView']>(fillPath(P.cniiSchedule, { monitored_id: id }), o, body),
    checks: (o: O, id: string) => get<Schemas['CniiCheckView'][]>(fillPath(P.cniiChecks, { monitored_id: id }), o),
};

export const continuityApi = {
    overview: (o: O) => get<Schemas['ContinuityOverview']>(P.contOverview, o),
    plans: (o: O) => get<Schemas['RecoveryPlanList']>(P.plans, o),
    createPlan: (o: O, body: Schemas['RecoveryPlanCreate']) => post<Schemas['RecoveryPlanView']>(P.plans, o, body),
    tested: (o: O, id: string, body: Schemas['RecoveryPlanTested']) => post<Schemas['RecoveryPlanView']>(fillPath(P.planTested, { plan_id: id }), o, body),
    requests: (o: O) => get<Schemas['RecoveryRequestList']>(P.requests, o),
    request: (o: O, id: string) => get<Schemas['RecoveryRequestView']>(fillPath(P.requestOne, { request_id: id }), o),
    submit: (o: O, body: Schemas['RecoveryRequestCreate']) => post<Schemas['RecoveryRequestView']>(P.requests, o, body),
    decide: (o: O, id: string, body: Schemas['RecoveryDecision']) => post<Schemas['RecoveryRequestView']>(fillPath(P.decision, { request_id: id }), o, body),
    progress: (o: O, id: string, body: Schemas['RecoveryProgress']) => post<Schemas['RecoveryRequestView']>(fillPath(P.progress, { request_id: id }), o, body),
    verify: (o: O, id: string, body: Schemas['RecoveryVerification']) => post<Schemas['RecoveryRequestView']>(fillPath(P.verify, { request_id: id }), o, body),
};

export const chatApi = {
    list: (o: O) => get<Schemas['ChatConversationList']>(P.convs, o),
    start: (o: O) => post<Schemas['ChatConversationView']>(P.convs, o, {}),
    get: (o: O, id: string) => get<Schemas['ChatConversationView']>(fillPath(P.conv, { conversation_id: id }), o),
    remove: (o: O, id: string) => del<void>(fillPath(P.conv, { conversation_id: id }), o),
    ask: (o: O, id: string, content: string) => post<Schemas['ChatExchange']>(fillPath(P.ask, { conversation_id: id }), o, { content }),
};

export const adminxApi = {
    billing: (o: O) => get<Schemas['BillingOverview']>(P.billing, o),
    createPlan: (o: O, body: Schemas['BillingPlanCreate']) => post<Schemas['BillingPlanView']>(P.plansAdmin, o, body),
    setPlanActive: (o: O, id: string, active: boolean) => patch<Schemas['BillingPlanView']>(fillPath(P.planAdmin, { plan_id: id }), o, { active }),
    setSubscription: (o: O, body: Schemas['SubscriptionSet']) => put<Schemas['BillingOverview']>(P.subs, o, body),
    exports: (o: O) => get<Schemas['DataExportList']>(P.exports, o),
    createExport: (o: O, body: Schemas['DataExportCreate']) => post<Schemas['DataExportView']>(P.exports, o, body),
    revokeExport: (o: O, id: string) => post<Schemas['DataExportView']>(fillPath(P.exportRevoke, { export_id: id }), o),
    teams: (o: O) => get<Schemas['TeamList']>(P.teams, o),
    createTeam: (o: O, body: Schemas['TeamCreate']) => post<Schemas['TeamView']>(P.teams, o, body),
    addMember: (o: O, id: string, body: Schemas['TeamMemberAdd']) => post<Schemas['TeamView']>(fillPath(P.teamMembers, { team_id: id }), o, body),
    removeMember: (o: O, id: string, userId: string) => del<Schemas['TeamView']>(fillPath(P.teamMember, { team_id: id, user_id: userId }), o),
    memberships: (o: O, userId: string) => get<Schemas['MembershipList']>(fillPath(P.memberships, { user_id: userId }), o),
    grant: (o: O, userId: string, body: Schemas['MembershipGrant']) => post<Schemas['MembershipList']>(fillPath(P.memberships, { user_id: userId }), o, body),
    revokeMembership: (o: O, userId: string, orgId: string) => del<Schemas['MembershipList']>(fillPath(P.membership, { user_id: userId, org_id: orgId }), o),
    analytics: (o: O) => get<Schemas['PlatformAnalytics']>(P.analytics, o),
    health: (o: O) => get<Schemas['PlatformHealth']>(P.health, o),
    quarantine: (o: O) => get<Schemas['QuarantineSummary']>(P.quarantine, o),
    onboarding: (o: O) => get<Schemas['OnboardingStatus']>(P.onboarding, o),
    audit: (o: O, q: Record<string, string | number | undefined>) => get<Schemas['AuditEventList']>(P.audit + queryString(q), o),
    mappings: (o: O) => get<Schemas['GroupMappingList']>(P.mappings, o),
    addMapping: (o: O, group: string, acknowledgeBroad = false) =>
        post<Schemas['GroupMapping']>(P.mappings, o, { group_name: group, acknowledge_broad_group: acknowledgeBroad } satisfies Schemas['GroupMappingCreate']),
    removeMapping: (o: O, id: string) => del<void>(fillPath(P.mapping, { mapping_id: id }), o),
};

/** Organization management (platform administrators). Organization-scoped data is read through the regular module APIs
 *  with that organization as X-Org-Id: the API re-checks the switch and the database's row-level security applies. */
export const orgApi = {
    directory: (o: O, f: { q?: string; status?: string; kind?: string; health?: string } = {}) =>
        get<Schemas['OrgDirectory']>(P.orgDirectory + queryString(f), o),
    detail: (o: O, id: string) => get<Schemas['OrgDetail']>(fillPath(P.org, { org_id: id }), o),
    create: (o: O, body: Schemas['AdminOrgCreate']) => post<Schemas['AdminOrg']>(P.orgs, o, body),
    update: (o: O, id: string, body: Schemas['OrgUpdate']) => patch<Schemas['OrgDetail']>(fillPath(P.org, { org_id: id }), o, body),
    setStatus: (o: O, id: string, body: Schemas['OrgStatusChange']) => post<Schemas['OrgDetail']>(fillPath(P.orgStatus, { org_id: id }), o, body),
    searchUsers: (o: O, q: string) => get<Schemas['UserSearchList']>(P.userSearch + queryString({ q }), o),
    users: (org: string) => get<Schemas['AdminUserList']>(P.orgUsers, org),
    createUser: (org: string, body: Schemas['AdminUserCreate']) => post<Schemas['AdminUserCreated']>(P.orgUsers, org, body),
    identities: (org: string) => get<Schemas['ServiceIdentityList']>(P.identities, org),
    issueIdentity: (org: string, body: Schemas['ServiceIdentityCreate']) => post<Schemas['ServiceIdentityIssued']>(P.identities, org, body),
    revokeIdentity: (org: string, id: string) => post<Schemas['ServiceIdentityView']>(fillPath(P.identityRevoke, { identity_id: id }), org),
    sites: (org: string) => get<Schemas['SiteList']>(P.sites, org),
    endpoints: (org: string) => get<Schemas['EndpointInventory']>(P.endpoints, org),
    soarPolicy: (org: string) => get<Schemas['SoarPolicyView']>(P.soarPolicy, org),
    // portals, branding, invitations and the provisioned agent group (platform administrators)
    portal: (o: O, id: string) => get<Schemas['OrgPortalView']>(fillPath(P.orgPortal, { org_id: id }), o),
    setPortal: (o: O, id: string, body: Schemas['OrgPortalUpdate']) => put<Schemas['OrgPortalView']>(fillPath(P.orgPortal, { org_id: id }), o, body),
    setLogo: (o: O, id: string, body: Schemas['LogoUpload']) => put<Schemas['OrgPortalView']>(fillPath(P.orgLogo, { org_id: id }), o, body),
    removeLogo: (o: O, id: string) => del<Schemas['OrgPortalView']>(fillPath(P.orgLogo, { org_id: id }), o),
    invitations: (o: O, id: string) => get<Schemas['InvitationList']>(fillPath(P.orgInvites, { org_id: id }), o),
    invite: (o: O, id: string, body: Schemas['InvitationCreate']) => post<Schemas['InvitationCreated']>(fillPath(P.orgInvites, { org_id: id }), o, body),
    revokeInvite: (o: O, id: string, inv: string) =>
        post<Schemas['InvitationView']>(fillPath(P.orgInviteRevoke, { org_id: id, invitation_id: inv }), o),
    agentGroup: (o: O, id: string) => get<Schemas['AgentGroupView']>(fillPath(P.orgAgentGroup, { org_id: id }), o),
    provisionAgentGroup: (o: O, id: string) => post<Schemas['AgentGroupView']>(fillPath(P.orgAgentGroup, { org_id: id }), o),
};

export const onboardingApi = {
    status: (o: O) => get<Schemas['TenantOnboarding']>(P.onboardingStatus, o),
    installer: (o: O, os: Schemas['InstallerRequest']['os'], endpoints: number) =>
        post<Schemas['InstallerCommand']>(P.onboardingInstaller, o, { os, endpoints } satisfies Schemas['InstallerRequest']),
    tickets: (o: O) => get<Schemas['AgentEnrollmentTicketList']>(P.onboardingTickets, o),
    deviceRequests: (o: O) => get<Schemas['DeviceAssessmentList']>(P.deviceRequests, o),
    deviceLink: (o: O, network_requested: boolean) =>
        post<Schemas['DeviceLink']>(P.deviceLinks, o, { network_requested } satisfies Schemas['DeviceLinkRequest']),
    revokeTicket: (o: O, id: string) => post<Schemas['AgentEnrollmentTicket']>(fillPath(P.onboardingTicketRevoke, { ticket_id: id }), o),
};

/** Syslog and agentless sources: registration is the only way a Wazuh-manager event (agent 000) reaches an organization. */
export const sourcesApi = {
    list: (o: O, includeRetired = false) => get<Schemas['LogSourceList']>(P.sources + queryString({ include_retired: includeRetired ? 'true' : undefined }), o),
    create: (o: O, body: Schemas['LogSourceCreate']) => post<Schemas['LogSourceView']>(P.sources, o, body),
    update: (o: O, id: string, body: Partial<Schemas['LogSourceUpdate']>) =>
        patch<Schemas['LogSourceView']>(fillPath(P.source, { source_id: id }), o, { clear_site: false, clear_network: false, ...body }),
    retire: (o: O, id: string, reason: string) => post<Schemas['LogSourceView']>(fillPath(P.sourceRetire, { source_id: id }), o, { reason }),
    reassign: (o: O, id: string, body: Schemas['LogSourceReassign']) => post<Schemas['LogSourceView']>(fillPath(P.sourceReassign, { source_id: id }), o, body),
    alerts: (o: O, id: string) => get<Schemas['AlertList']>(P.alerts + queryString({ log_source_id: id, limit: 25 }), o),
    verify: (o: O, id: string) => post<Schemas['LogSourceView']>(fillPath(P.sourceVerify, { source_id: id }), o),
};
