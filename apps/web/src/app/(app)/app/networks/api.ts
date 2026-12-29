// Private networks API (served by FastAPI; the browser never talks to the private network service or to a connector).
import { request, type Schemas } from '@/foundation/api/client';
import { fillPath, type ApiPath } from '@/foundation/api/paths';

export type NetworkList = Schemas['NetworkList'];
export type NetworkDetail = Schemas['NetworkDetail'];
export type NetworkSummary = Schemas['NetworkSummary'];
export type CidrView = Schemas['CidrView'];
export type ConnectorView = Schemas['ConnectorView'];
export type ConnectorInstall = Schemas['ConnectorInstall'];
export type NetworkCreate = Schemas['NetworkCreate'];

const P = {
    list: '/api/v1/private-networks',
    one: '/api/v1/private-networks/{network_id}',
    cidrs: '/api/v1/private-networks/{network_id}/cidrs',
    cidr: '/api/v1/private-networks/{network_id}/cidrs/{cidr_id}',
    decision: '/api/v1/private-networks/{network_id}/cidrs/{cidr_id}/decision',
    sync: '/api/v1/private-networks/{network_id}/sync',
    connectors: '/api/v1/private-networks/{network_id}/connectors',
    ticket: '/api/v1/private-networks/{network_id}/connectors/{connector_id}/ticket',
    revoke: '/api/v1/private-networks/{network_id}/connectors/{connector_id}/revoke',
    events: '/api/v1/private-networks/{network_id}/events',
    assets: '/api/v1/private-networks/{network_id}/assets',
    scanScope: '/api/v1/private-networks/{network_id}/scan-scope',
    verification: '/api/v1/private-networks/{network_id}/verification',
    upgrade: '/api/v1/private-networks/{network_id}/overlay/upgrade',
    discovery: '/api/v1/private-networks/{network_id}/discovery',
    discoveryCancel: '/api/v1/private-networks/{network_id}/discovery/{run_id}/cancel',
    hosts: '/api/v1/private-networks/{network_id}/hosts',
    host: '/api/v1/private-networks/{network_id}/hosts/{host_id}',
    inventory: '/api/v1/private-networks/{network_id}/hosts/inventory',
} as const satisfies Record<string, ApiPath>;

type O = string | null;
const n = (network_id: string) => ({ network_id });

export const networksApi = {
    list: (o: O) => request<NetworkList>(P.list, { orgId: o }),
    create: (o: O, body: NetworkCreate) => request<NetworkDetail>(P.list, { method: 'POST', orgId: o, body }),
    get: (o: O, id: string) => request<NetworkDetail>(fillPath(P.one, n(id)), { orgId: o }),
    update: (o: O, id: string, body: Schemas['NetworkUpdate']) => request<NetworkDetail>(fillPath(P.one, n(id)), { method: 'PATCH', orgId: o, body }),
    remove: (o: O, id: string) => request<void>(fillPath(P.one, n(id)), { method: 'DELETE', orgId: o }),
    addCidr: (o: O, id: string, cidr: string, note = '') => request<CidrView>(fillPath(P.cidrs, n(id)), { method: 'POST', orgId: o, body: { cidr, note } }),
    removeCidr: (o: O, id: string, cidrId: string) => request<void>(fillPath(P.cidr, { ...n(id), cidr_id: cidrId }), { method: 'DELETE', orgId: o }),
    decide: (o: O, id: string, cidrId: string, decision: 'approve' | 'reject', note = '') =>
        request<NetworkDetail>(fillPath(P.decision, { ...n(id), cidr_id: cidrId }), { method: 'POST', orgId: o, body: { decision, note } }),
    sync: (o: O, id: string) => request<NetworkDetail>(fillPath(P.sync, n(id)), { method: 'POST', orgId: o, body: {} }),
    addConnector: (o: O, id: string, name: string) => request<ConnectorInstall>(fillPath(P.connectors, n(id)), { method: 'POST', orgId: o, body: { name } }),
    reissue: (o: O, id: string, connectorId: string) =>
        request<ConnectorInstall>(fillPath(P.ticket, { ...n(id), connector_id: connectorId }), { method: 'POST', orgId: o, body: {} }),
    revoke: (o: O, id: string, connectorId: string) =>
        request<ConnectorView>(fillPath(P.revoke, { ...n(id), connector_id: connectorId }), { method: 'POST', orgId: o, body: {} }),
    events: (o: O, id: string) => request<Schemas['NetworkEventList']>(fillPath(P.events, n(id)), { orgId: o }),
    assets: (o: O, id: string) => request<Schemas['NetworkAssetList']>(fillPath(P.assets, n(id)), { orgId: o }),
    scanScope: (o: O, id: string) => request<Schemas['NetworkScanScope']>(fillPath(P.scanScope, n(id)), { orgId: o }),
    setVerification: (o: O, id: string, target: string, port: number) =>
        request<NetworkDetail>(fillPath(P.verification, n(id)), { method: 'PUT', orgId: o, body: { target, port } }),
    upgrade: (o: O, id: string) => request<NetworkDetail>(fillPath(P.upgrade, n(id)), { method: 'POST', orgId: o, body: {} }),
    startDiscovery: (o: O, id: string, profile: DiscoveryProfile) =>
        request<DiscoveryRun>(fillPath(P.discovery, n(id)), { method: 'POST', orgId: o, body: { profile, cidrs: [], confirm: true } }),
    discoveryRuns: (o: O, id: string) => request<Schemas['DiscoveryRunList']>(fillPath(P.discovery, n(id)), { orgId: o }),
    cancelDiscovery: (o: O, id: string, runId: string) => request<DiscoveryRun>(fillPath(P.discoveryCancel, { ...n(id), run_id: runId }), { method: 'POST', orgId: o, body: {} }),
    hosts: (o: O, id: string) => request<Schemas['HostList']>(fillPath(P.hosts, n(id)), { orgId: o }),
    host: (o: O, id: string, hostId: string) => request<HostDetail>(fillPath(P.host, { ...n(id), host_id: hostId }), { orgId: o }),
    addToInventory: (o: O, id: string, hostIds: string[]) => request<Schemas['AdoptResult']>(fillPath(P.inventory, n(id)), { method: 'POST', orgId: o, body: { host_ids: hostIds } }),
};

export type DiscoveryRun = Schemas['DiscoveryRunView'];
export type DiscoveryProfile = DiscoveryRun['profile'];
export type HostView = Schemas['HostView'];
export type HostDetail = Schemas['HostDetail'];
export const PROFILES: readonly (readonly [DiscoveryProfile, string, string])[] = [
    ['hosts', 'Find hosts only', 'Which addresses answer. No ports are tested.'],
    ['common', 'Hosts and common services', 'Also tests about 30 common TCP ports (SSH, web, file sharing, databases, remote desktop).'],
    ['web', 'Hosts and web services', 'Also tests 12 common web ports.'],
    ['extended', 'Hosts and extended services', 'Also tests about 50 TCP ports, including printers, directory and management services.'],
];
export const RUN_STATE: Record<DiscoveryRun['status'], { label: string; tone: Tone }> = {
    queued: { label: 'Waiting for the connector', tone: 'warning' }, running: { label: 'Running', tone: 'warning' }, completed: { label: 'Completed', tone: 'good' },
    partial: { label: 'Incomplete', tone: 'warning' }, failed: { label: 'Failed', tone: 'critical' }, cancelled: { label: 'Cancelled', tone: 'neutral' },
};

type Tone = 'good' | 'warning' | 'critical' | 'neutral';
export const NETWORK_STATE: Record<NetworkSummary['state'], { label: string; tone: Tone }> = {
    registered: { label: 'Registered', tone: 'neutral' },
    pending_enrollment: { label: 'Waiting for connector', tone: 'warning' },
    enrolled: { label: 'Connector enrolled', tone: 'warning' },
    provisioning: { label: 'Setting up', tone: 'warning' },
    ready: { label: 'Ready', tone: 'good' },
    degraded: { label: 'Degraded', tone: 'warning' },
    offline: { label: 'Offline', tone: 'critical' },
    error: { label: 'Needs attention', tone: 'critical' },
    removed: { label: 'Disabled', tone: 'neutral' },
};
export const LAN_STATE: Record<ConnectorView['lan_state'], { label: string; tone: Tone }> = {
    none: { label: 'Not checked', tone: 'neutral' }, passed: { label: 'Reached', tone: 'good' }, failed: { label: 'Not reachable', tone: 'critical' },
};

export const ENVIRONMENTS: readonly (readonly [NetworkCreate['environment'], string, string])[] = [
    ['office', 'Office', 'A branch or head office LAN'],
    ['data_centre', 'Data centre', 'Servers in a colocation or on-premises facility'],
    ['cloud_vpc', 'Cloud VPC', 'A virtual private network in a cloud provider'],
    ['laboratory', 'Laboratory', 'A test, research or lab network'],
    ['other', 'Other', 'Any other private network'],
];
export const envLabel = (e: string) => ENVIRONMENTS.find((x) => x[0] === e)?.[1] ?? e;

export const CONNECTION: Record<NetworkSummary['connection'], { label: string; tone: 'good' | 'warning' | 'critical' | 'neutral' }> = {
    connected: { label: 'Connected', tone: 'good' },
    offline: { label: 'Offline', tone: 'critical' },
    pending: { label: 'Waiting for connector', tone: 'warning' },
    no_connector: { label: 'No connector', tone: 'neutral' },
    disabled: { label: 'Disabled', tone: 'neutral' },
};
export const CONNECTOR_STATE: Record<ConnectorView['state'], { label: string; tone: 'good' | 'warning' | 'critical' | 'neutral' }> = {
    online: { label: 'Online', tone: 'good' },
    offline: { label: 'Offline', tone: 'critical' },
    pending: { label: 'Not enrolled yet', tone: 'warning' },
    revoked: { label: 'Revoked', tone: 'neutral' },
};
export const RANGE_STATE: Record<CidrView['status'], { label: string; tone: 'good' | 'warning' | 'critical' | 'neutral' }> = {
    approved: { label: 'Approved', tone: 'good' }, pending: { label: 'Waiting for approval', tone: 'warning' }, rejected: { label: 'Rejected', tone: 'critical' },
};
export const EVENT_LABEL: Record<string, string> = {
    network_registered: 'Network registered', network_disabled: 'Network disabled', network_enabled: 'Network enabled',
    range_requested: 'Range requested', range_approved: 'Range approved', range_rejected: 'Range rejected', range_removed: 'Range removed',
    connector_added: 'Connector added', connector_enrolled: 'Connector enrolled', connector_online: 'Connector online',
    connector_offline: 'Connector stopped reporting', connector_reconnected: 'Connector reconnected', connector_revoked: 'Connector revoked',
    ticket_reissued: 'New install command issued', route_unapproved: 'Unapproved range advertised', overlay_sync_failed: 'Access path update failed',
    peer_cleanup_done: 'Connector cleanup finished', verification_target_set: 'Verification host set',
    connectivity_check_passed: 'Connectivity check passed', connectivity_check_failed: 'Connectivity check failed',
    routing_peer_connected: 'Routing peer connected', routing_peer_disconnected: 'Routing peer disconnected',
    overlay_upgraded: 'Routing model upgraded', overlay_upgrade_failed: 'Routing model upgrade failed',
    discovery_requested: 'Discovery requested', hosts_added_to_inventory: 'Hosts added to the inventory',
};
const BAD = new Set(['connector_offline', 'route_unapproved', 'overlay_sync_failed', 'range_rejected', 'connector_revoked', 'connectivity_check_failed', 'routing_peer_disconnected', 'overlay_upgrade_failed']);
export const eventTone = (k: string): 'critical' | 'good' | 'neutral' => (BAD.has(k) ? 'critical' : k.includes('online') || k.includes('approved') || k.includes('enrolled') || k.includes('reconnected') ? 'good' : 'neutral');

/** A range as typed by a person: private IPv4 with a prefix from /16 to /32. The API validates it again and is the authority. */
export function rangeProblem(raw: string): string | null {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(raw.trim());
    if (!m) return 'Use the form 192.168.10.0/24';
    const o = m.slice(1, 5).map(Number); const p = Number(m[5]);
    if (o.some((x) => x > 255) || p > 32) return 'Not a valid IPv4 range';
    if (p < 16) return 'Ranges larger than /16 are not accepted';
    const priv = o[0] === 10 || (o[0] === 172 && o[1] >= 16 && o[1] <= 31) || (o[0] === 192 && o[1] === 168);
    return priv ? null : 'Only private ranges are accepted (10.x, 172.16–31.x, 192.168.x)';
}
