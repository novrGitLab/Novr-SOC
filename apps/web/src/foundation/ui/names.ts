// Product names for values that come from the API as identifiers (contract values that are never renamed). Every place
// that shows such a value goes through these maps, so infrastructure and vendor names never reach the screen.
// Product vocabulary: NovrSIEM (detection engine), Endpoint Intelligence (endpoint agents), NovrVMS (vulnerability management),
// NovrFORWARDER (telemetry forwarding), NovrSOAR (response execution), NHAAI (analysis; its model runtime: "NHAAI interface").

const SOURCES: Record<string, string> = {
    wazuh: 'Managed endpoint', wazuh_manager: 'NovrSIEM', wazuh_indexer: 'NovrSIEM event store', wazuh_sync: 'Endpoint Intelligence sync',
    vms: 'NovrVMS', manual: 'manual entry', log_source: 'log source', collector: 'collector', email: 'email domain',
    local_fixture: 'local fixture', stix: 'STIX', taxii: 'TAXII', brand_protection: 'brand protection', email_security: 'email security',
};

const ACTIVITIES: Record<string, string> = {
    wazuh_agent: 'Endpoint Intelligence detection', novrvms_agent: 'NovrVMS endpoint agent (retired, history)',
    vuln_openvas: 'Vulnerability Assessment scan', vuln_nuclei: 'Web exposure checks (retired)', ports: 'Service discovery (retired)',
    discovery: 'Network discovery',
};

const IDENTITY_KINDS: Record<string, string> = {
    vms_worker: 'NovrVMS', forwarder: 'NovrFORWARDER', ti_feeder: 'Threat intelligence feeder', email_gateway: 'Email gateway',
    collector: 'Collector', backup_agent: 'Backup agent',
};

const IDENTIFIER_KINDS: Record<string, string> = { wazuh_agent: 'Endpoint Intelligence agent id' };

const pretty = (v: string) => v.replace(/_/g, ' ');

/** A data source or connector (asset sources, sync runs, alert sources, connectors). */
export const sourceName = (v: string | null | undefined) => (v ? SOURCES[v] ?? pretty(v) : '—');
/** A VMS scan activity (vuln_openvas, ports, ...). */
export const assessmentProfileName = (v: string) => (v === 'discovery' ? 'Discovery (hosts, ports, services)' : v === 'full' ? 'Full and very deep' : 'Standard (full and fast)');
export const activityName = (v: string | null | undefined) => (v ? ACTIVITIES[v] ?? pretty(v) : '—');
/** A machine identity kind (vms_worker, forwarder, ...). */
export const identityKindName = (v: string | null | undefined) => (v ? IDENTITY_KINDS[v] ?? pretty(v) : '—');
/** An asset identifier kind (wazuh_agent, ip, fqdn, ...). */
export const identifierKindName = (v: string) => IDENTIFIER_KINDS[v] ?? v;

// ---- Customer-facing capability vocabulary ------------------------------------------------------------------------------------------
// The platform's assessment capabilities are shown by what they do, never by the tool behind them. Internal identifiers (engine ids,
// worker names, API values) are unchanged; every place that shows one goes through these helpers.
export type Capability = { name: string; purpose: string };
const CAPABILITIES: Record<string, Capability> = {
    greenbone: { name: 'Vulnerability Assessment', purpose: 'Finds vulnerabilities on hosts and services, with or without a login.' },
    nmap: { name: 'Network Discovery', purpose: 'Finds which hosts are alive and which services they expose.' },
    subfinder: { name: 'Subdomain Discovery', purpose: 'Finds subdomains of your public domains.' },
    dnsx: { name: 'DNS Intelligence', purpose: 'Resolves and verifies the DNS records of discovered names.' },
    httpx: { name: 'Web Service Discovery', purpose: 'Finds which discovered names serve live web applications.' },
    wazuh: { name: 'Endpoint Intelligence', purpose: 'Reads the vulnerability and configuration data your endpoint agents already report. Sends nothing to the network.' },
    nuclei: { name: 'Web Exposure Assessment', purpose: 'Checks web applications for known exposures. Not enabled by default.' },
};
/** The plain capability behind an engine id (greenbone, nmap, ...). Unknown ids fall back to a readable form. */
export const capability = (engine: string): Capability => {
    const id = engine.replace(/^engine\./, '');
    return CAPABILITIES[id.toLowerCase()] ?? { name: pretty(id).replace(/^./, (c) => c.toUpperCase()), purpose: '' };
};

const VENDOR_WORDS: Array<[RegExp, string]> = [
    [/(?<![A-Za-z])greenbone(?:[ _-]?gmp)?(?![A-Za-z])/gi, 'Vulnerability Assessment'], [/(?<![A-Za-z])openvas(?![A-Za-z])/gi, 'Vulnerability Assessment'],
    [/(?<![A-Za-z])nmap(?![A-Za-z])/gi, 'Network Discovery'], [/(?<![A-Za-z])subfinder(?![A-Za-z])/gi, 'Subdomain Discovery'],
    [/(?<![A-Za-z])dnsx(?![A-Za-z])/gi, 'DNS Intelligence'], [/(?<![A-Za-z])httpx(?![A-Za-z])/gi, 'Web Service Discovery'],
    [/(?<![A-Za-z])wazuh(?![A-Za-z])/gi, 'Endpoint Intelligence'], [/(?<![A-Za-z])nuclei(?![A-Za-z])/gi, 'Web Exposure Assessment'],
];
/** Text that arrives from the API (engine notes, stage details, worker detail): vendor and tool names become capability names. */
export const customerText = (v: string | null | undefined) => (v ? VENDOR_WORDS.reduce((t, [re, to]) => t.replace(re, to), v) : '');
/** A scanner shown to a customer: its role, never its host, container or identity name. */
export const scannerLabel = (engine: string | null | undefined, index = 0) =>
    `${engine ? capability(engine).name : 'Assessment'} scanner${index > 0 ? ` ${index + 1}` : ''}`;
