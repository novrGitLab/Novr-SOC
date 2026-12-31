// The report templates this installation can actually generate. A template is a stored report type: the API reads the organization's records for
// the period and every section states whether its source was available. A template with no backing type is listed with the dependency, never faked.
import type { Schemas } from '@/foundation/api/client';

export type ReportTypeKey = Schemas['ReportRequest']['type'];
export type Category = 'Executive' | 'Operational' | 'Technical' | 'Assurance';

export interface Template {
    key: string; title: string; category: Category; type: ReportTypeKey | null; summary: string;
    module: { label: string; href: string } | null; dependency?: string;
}

export const TEMPLATES: Template[] = [
    { key: 'executive', title: 'Executive Security Report', category: 'Executive', type: 'executive', summary: 'Posture, exposure, incidents and remediation progress for leadership.', module: { label: 'Overview', href: '/app' } },
    { key: 'secops', title: 'SOC Operations Report', category: 'Operational', type: 'secops', summary: 'Alerts, cases, workload and response across the period.', module: { label: 'Alerts', href: '/app/alerts' } },
    { key: 'sla', title: 'SLA Performance Report', category: 'Operational', type: 'sla', summary: 'Response and resolution targets met and breached, by severity.', module: { label: 'SLA management', href: '/app/sla' } },
    { key: 'incident', title: 'Incident Report', category: 'Operational', type: null, summary: 'A single incident from detection to resolution.', module: { label: 'Cases', href: '/app/cases' }, dependency: 'The API has no per-incident report type yet. Case detail pages hold the incident timeline.' },
    { key: 'vms_technical', title: 'Vulnerability Assessment Report', category: 'Technical', type: 'vms_technical', summary: 'Findings, affected assets, evidence and CVE intelligence.', module: { label: 'Findings', href: '/app/vms/findings' } },
    { key: 'vms_executive', title: 'Vulnerability Remediation Report', category: 'Executive', type: 'vms_executive', summary: 'Exposure, ageing and remediation progress in business terms.', module: { label: 'Remediation', href: '/app/vms/remediation' } },
    { key: 'threat_intel', title: 'Threat Intelligence Report', category: 'Technical', type: 'threat_intel', summary: 'Matched intelligence, actors, advisories and CVEs relevant to the organization.', module: { label: 'Threat insights', href: '/app/insights' } },
    { key: 'cnii_sector', title: 'CNII Monitoring Report', category: 'Assurance', type: 'cnii_sector', summary: 'Designated-sector monitoring, authorizations and exposure.', module: { label: 'CNII monitoring', href: '/app/cnii' } },
    { key: 'email_security', title: 'Email Security Report', category: 'Technical', type: 'email_security', summary: 'Domain protection and email threats.', module: { label: 'Email security', href: '/app/email' } },
    { key: 'brand_protection', title: 'Brand Protection Report', category: 'Technical', type: 'brand_protection', summary: 'Impersonation, suspicious domains and takedown progress.', module: { label: 'Brand protection', href: '/app/brand' } },
    { key: 'organization_summary', title: 'Asset and Endpoint Coverage Report', category: 'Operational', type: 'organization_summary', summary: 'Inventory, endpoints and what each source reported for the organization.', module: { label: 'Asset inventory', href: '/app/assets' } },
    { key: 'compliance_sca', title: 'Compliance and Assurance Report', category: 'Assurance', type: 'compliance_sca', summary: 'Configuration compliance from Endpoint Intelligence agent assessments.', module: { label: 'Security posture', href: '/app/posture' } },
    { key: 'audit', title: 'Audit Report', category: 'Assurance', type: 'audit', summary: 'Who did what, for the period.', module: { label: 'Audit log', href: '/app/audit' } },
    { key: 'platform_health', title: 'Platform Health Report', category: 'Operational', type: null, summary: 'Service, worker and integration health over time.', module: { label: 'Platform health', href: '/app/admin/health' }, dependency: 'The API has no platform health report type yet. The Platform health page shows the current state.' },
];

export const CATEGORY_OF: Record<string, Category> = Object.fromEntries(
    TEMPLATES.filter((t) => t.type).map((t) => [t.type as string, t.category]),
) as Record<string, Category>;
CATEGORY_OF.soc_monthly = 'Operational';

export const TITLE_OF: Record<string, string> = Object.fromEntries(TEMPLATES.filter((t) => t.type).map((t) => [t.type as string, t.title]));
TITLE_OF.soc_monthly = 'SOC monthly report';

export const PERIODS = [['7', 'Last 7 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days'], ['365', 'Last 12 months']] as const;

/** A link to the global centre with the module's template and the period preselected. The organization is always the active one. */
export const reportHref = (type: ReportTypeKey, days = 30) => `/app/reports/generate?type=${type}&days=${days}`;
