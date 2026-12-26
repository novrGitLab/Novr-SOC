# Endpoint monitoring and scanning architecture

| Concern | Component |
|---|---|
| Endpoint monitoring and endpoint vulnerability detection | **Wazuh agent** (the only endpoint agent) |
| Network scanning, discovery, service identification, network vulnerability assessment | **Greenbone Community Edition** (GMP; no Greenbone endpoint agent, no Agent Controller) |
| One vulnerability-management experience: findings, lifecycle, reports, retests | **NovrVMS** (orchestration layer, not an endpoint agent) |

Retired (code preserved on branch `archive/novragent-novrvms-agent-greenbone-controller-nmap-nuclei-pre-retirement`): the custom NovrAgent
installer and supervisor, the NovrVMS endpoint agent and its scheduled tasks and lifecycle APIs, the Greenbone Agent Controller and
`greenbone_agent` component, non-executing collector types, and the nmap, nuclei and discovery scan activities. Migration `0037`
marks the retired components `removed`, clears their credential hashes (irreversible by design) and cancels queued jobs of retired
activities. Historical NovrVMS assessments and reports remain readable in the database.

The generated installer enrols the official Wazuh agent with a server-controlled, organization-bound enrollment ticket and binds the
resulting agent to the organization's asset record. Installers never uninstall an existing Wazuh agent.
