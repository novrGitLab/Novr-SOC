"""Settings. Every problem is reported by setting NAME, never by value (port of legacy lib/configCheck.ts).

Guards (port of legacy lib/runtimeEnv.ts behaviour):
  * development/test may only use a loopback database host;
  * a host listed in NOVRSOC_PRODUCTION_DATABASE_HOSTS is refused unless NOVRSOC_ENV=production;
  * production requires secure session cookies and disables the interactive docs.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
API_ENV_FILE = Path(__file__).resolve().parents[2] / ".env"


class ConfigError(ValueError):
    """A configuration problem. The message names settings only."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="NOVRSOC_", env_file=API_ENV_FILE, env_file_encoding="utf-8",
                                      extra="ignore")

    env: Literal["development", "test", "staging", "production"] = "development"
    database_url: SecretStr
    production_database_hosts: str = ""

    session_ttl_minutes: int = Field(default=720, ge=5, le=7 * 24 * 60)
    session_cookie_secure: bool = True
    session_cookie_name: str = "novrsoc_session"
    csrf_cookie_name: str = "novrsoc_csrf"
    login_max_failures: int = Field(default=5, ge=3, le=20)
    login_lockout_minutes: int = Field(default=15, ge=1, le=24 * 60)

    docs_enabled: bool | None = None
    # Wazuh data source. local_fixture is development/test only. live (Phase 5) uses the read-only, TLS-verified
    # clients configured from WAZUH_* / WAZUH_INDEXER_* environment variables (app/connectors/wazuh_live.py).
    wazuh_mode: Literal["unconfigured", "local_fixture", "live"] = "unconfigured"
    # NHAAI inference backend used by the NHAAI worker (never by the API process). NVIDIA NIM is the only provider; test_adapter is
    # a deterministic, labelled stand-in for development/test. There is no local model and no fallback.
    nhai_backend: Literal["unconfigured", "test_adapter", "nim"] = "unconfigured"
    # Per-capability NVIDIA models (app/nhai/models.py). The default model is NP_BULK_MODEL; an empty approved list means "the default only".
    nhai_approved_models: str = ""
    nhai_capability_models: str = ""
    nhai_inference_timeout_seconds: int = Field(default=300, ge=10, le=300)
    nhai_max_output_tokens: int = Field(default=384, ge=64, le=1024)
    nhai_max_prompt_chars: int = Field(default=12_000, ge=1_000, le=64_000)
    nhai_job_deadline_seconds: int = Field(default=1_800, ge=60, le=6 * 3600)
    # The model's context window (tokens). The whole prompt (system rules, evidence, output schema) plus the answer must fit
    # (checked at worker start by nhai_budget()).
    nhai_context_tokens: int = Field(default=8192, ge=2048, le=131072)
    # Platform kill switch for sending evidence to NVIDIA. Organizations can narrow it further (ai_org_controls); nothing can widen it.
    nhai_external_provider_enabled: bool = True
    # NVIDIA NIM. The API key is read from this FILE (mode 0400); the base URL and default model come from NP_LLM_BASE_URL /
    # NIM_BASE_URL and NP_BULK_MODEL in the worker's environment (app/connectors/nim.py). Empty = NIM is not configured.
    # Threat-intelligence enrichment providers (customer observables are SENT to a third party only after a per-organization
    # consent). One 0400 key file per provider, named <provider>.key, in this directory. Empty = no provider has a credential.
    ti_enrichment_key_dir: str = ""
    ti_enrichment_cache_hours: int = Field(default=24, ge=1, le=720)
    ti_enrichment_timeout_seconds: int = Field(default=8, ge=2, le=30)
    nhai_nim_api_key_file: str = ""
    nhai_nim_allowed_hosts: str = ""        # extra hosts for a self-hosted NIM (default: hosts ending in .nvidia.com)
    nhai_nim_timeout_seconds: int = Field(default=60, ge=10, le=300)
    # Evidence reference types allowed to leave the platform. Empty = the approved default set (alerts, indicators, vulnerability
    # findings, asset metadata, posture, chat) from app/nhai/egress.py. Comma-separated; credential, session and identity types are
    # refused even when listed.
    nhai_external_allowed_ref_types: str = ""
    # No AI token cap (owner decision 2026-12-08): usage is metered in ai_usage_events only. A leftover
    # NOVRSOC_AI_ORG_TOKEN_BUDGET_DAILY in an env file is ignored (extra="ignore").
    # Retention (DEC-12). 0 = keep. Retention is reported by dry run only; nothing is deleted by these settings alone.
    retention_ai_usage_days: int = Field(default=0, ge=0, le=3650)
    retention_indicators_days: int = Field(default=0, ge=0, le=3650)
    # Destructive retention is OFF. Enabling it needs DEC-12 approval and an explicit per-environment decision.
    retention_apply_enabled: bool = False
    # Scheduled NON-destructive dry run (reports what retention would affect). Runs only while at least one period above is > 0.
    retention_dry_run_interval_hours: int = Field(default=24, ge=1, le=720)
    # TOTP MFA. The issuer label shown in authenticator apps. Enforcement per role is off until the enrolment flow is live.
    mfa_issuer: str = Field(default="NovrSOC", min_length=1, max_length=64)
    mfa_required_roles: str = ""
    # SOAR execution bridge on Server 1 (pilot: a local bridge on loopback with the simulated adapter). Unset = no
    # consequential step can be dispatched (it fails honestly; nothing executes).
    soar_bridge_url: str = ""
    soar_bridge_key_id: str = Field(default="server2-soar", pattern=r"^[a-z0-9_.-]{1,60}$")
    soar_bridge_key_file: str = ""
    soar_bridge_ca_cert: str = ""
    # VMS scanning: disabled; local_test_targets (development: scopes limited to loopback and *.test / *.localhost);
    # authorized_scopes (scopes approved by the organization, held to its scan policy: protected networks, windows,
    # rate and concurrency caps). Even then nothing runs until an organization enables its policy AND a worker runs a
    # scanning engine inside a network it declares (services/vms-worker).
    vms_scanning: Literal["disabled", "local_test_targets", "authorized_scopes"] = "disabled"
    # Platform-wide scan caps across ALL organizations (each organization's own policy cap still applies): they protect
    # PostgreSQL and the API from result ingestion bursts, and the single Greenbone stack from parallel tasks.
    vms_max_running_scans: int = Field(default=2, ge=1, le=32)
    # Keyless CVE enrichment for each organization's open findings (jobs worker): CISA KEV catalog and FIRST EPSS.
    # 0 hours = off. Only public CVE identifiers leave the platform.
    ti_cve_sync_hours: int = Field(default=24, ge=0, le=168)
    # KEV-to-alert correlation (jobs worker): relates the organization's known-exploited CVEs to its recent alerts. Evidence only.
    # 0 minutes = off (the default: it is switched on per environment, by decision). The look-back bounds how many alerts each run scans.
    ti_kev_correlation_minutes: int = Field(default=0, ge=0, le=1440)
    ti_kev_lookback_days: int = Field(default=7, ge=1, le=90)
    ti_kev_url: str = Field(default="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                            pattern=r"^https://")
    ti_epss_url: str = Field(default="https://api.first.org/data/v1/epss", pattern=r"^https://")
    vms_max_running_greenbone: int = Field(default=1, ge=1, le=8)
    # VLM discovery engines (scope-bound, run by the separate tool-bearing worker image services/vlm-engines): Nmap network
    # discovery and service identification, and Subfinder/dnsx/httpx external attack-surface discovery.
    # Default on (owner decision 2026-12-26); with it off those activities are refused exactly as before and Greenbone stays the only scan activity.
    vlm_discovery: bool = True
    # Store formula 2.0 (explained risk: EPSS, exploitation, exposure, criticality, corroboration) as the finding score and priority.
    # Default on (owner decision 2026-12-26). Off: the explanation is still shown beside the stored formula 1.0 value, and nothing already prioritized is moved.
    vlm_risk_v2: bool = True
    # Wazuh agent groups that collect agents but never establish ownership (an agent's organization must come from a
    # group mapped to exactly one organization). Comma-separated; `default` is where Wazuh enrolls every new agent.
    wazuh_collection_groups: str = Field(default="default", pattern=r"^[A-Za-z0-9_.,-]{0,500}$")
    # Events the Wazuh manager generates itself (agent 000, not a registered syslog/agentless source): stored under the
    # platform organization (they describe NovrSOC's own infrastructure), or quarantined.
    manager_events: Literal["platform", "quarantine"] = "platform"
    # Brand Protection lookalike resolution source: unconfigured, or test_adapter (deterministic, no live DNS)
    brand_resolver: Literal["unconfigured", "test_adapter", "rdap"] = "unconfigured"  # rdap: RDAP + certificate transparency
    service_name: str = "novrsoc-api"

    # ---- organization portals (one shared deployment; the host selects branding and restricts sign-in, never grants)
    # Hosts that serve the central platform (Command Center, every staff sign-in). Comma separated, lower case.
    platform_hosts: str = Field(default="localhost,127.0.0.1,testserver", pattern=r"^[a-z0-9.,:-]{1,1000}$")
    # Organization portals are <subdomain>.<portal_base_domain> (wildcard DNS and TLS). Empty = portals off.
    portal_base_domain: str = Field(default="", pattern=r"^$|^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
    # Take the host from X-Forwarded-Host instead of Host: ONLY behind a proxy that overwrites it (the local Next.js
    # proxy in development). Production nginx passes the real Host and refuses unknown server names.
    trust_forwarded_host: bool = False
    # How links handed to people (invitations, installer downloads) are written.
    public_scheme: Literal["https", "http"] = "https"
    public_port: int = Field(default=0, ge=0, le=65535)          # 0: the scheme's default port
    public_platform_host: str = Field(default="", pattern=r"^$|^[a-z0-9.-]{1,253}$")
    invitation_ttl_hours: int = Field(default=72, ge=1, le=14 * 24)
    # Wazuh agent enrollment is server-controlled: NovrSOC registers each agent on the NovrSIEM manager itself (manager_api:
    # a dedicated, least-privilege manager API user, WAZUH_ENROLLMENT_URL / _USER / _PASSWORD / _CA_CERT), in the
    # organization's provisioned group, against an organization-bound enrollment ticket. disabled = no installer.
    enrollment_mode: Literal["disabled", "manager_api"] = "disabled"
    enrollment_ticket_ttl_minutes: int = Field(default=60, ge=10, le=24 * 60)
    # Private networks (migration 0044): customer connectors provisioned as managed NetBird peers (NETBIRD_URL,
    # NETBIRD_API_TOKEN, NETBIRD_MANAGEMENT_URL, NETBIRD_SCANNER_GROUP). disabled = networks and ranges can be registered, but no
    # connector can enroll and no route exists.
    private_networks_mode: Literal["disabled", "netbird"] = "disabled"
    connector_ticket_ttl_minutes: int = Field(default=60, ge=10, le=24 * 60)
    connector_heartbeat_seconds: int = Field(default=60, ge=15, le=300)
    # Ranges no customer may register (the platform's own addresses), comma separated CIDRs.
    private_networks_reserved: str = Field(default="10.0.0.0/24,10.10.0.0/24", pattern=r"^[0-9./,]*$")
    agent_manager_address: str = Field(default="", pattern=r"^$|^[A-Za-z0-9.-]{1,253}$")
    agent_manager_port: int = Field(default=1514, ge=1, le=65535)
    # Agent package version. Empty: the manager's own version (read from it). A value must not be newer than the
    # manager and must share its major version; otherwise installers are refused as incompatible.
    agent_version: str = Field(default="", pattern=r"^$|^[0-9]+\.[0-9]+\.[0-9]+$")
    # Scheduled Wazuh -> asset and vulnerability sync per organization (jobs worker). The schedule is part of the platform: a value
    # below 5 (including a legacy 0 = "on demand only") means the 15 minute default, so endpoint data can never silently go stale.
    asset_sync_interval_minutes: int = Field(default=15, ge=0, le=7 * 24 * 60)

    @property
    def effective_asset_sync_minutes(self) -> int:
        return self.asset_sync_interval_minutes if self.asset_sync_interval_minutes >= 5 else 15
    # Abuse protection of the public endpoints (portal identity, invitations, installer, enrollment).
    rate_limits_enabled: bool = True
    # Where devices send syslog (shown in the device guides).
    syslog_collector_address: str = Field(default="", pattern=r"^$|^[A-Za-z0-9.-]{1,253}$")
    syslog_collector_port: int = Field(default=514, ge=1, le=65535)

    # ---- MSSP operations (migration 0025)
    # Transactional email through Brevo (https://api.brevo.com/v3/smtp/email). The API key is read from a FILE
    # (mode 0400), never from the environment value itself. Empty = email is not configured (in-app notifications only).
    mail_provider: Literal["disabled", "brevo"] = "disabled"
    brevo_api_key_file: str = ""
    mail_from: str = Field(default="", pattern=r"^$|^[^@\s]{1,64}@[A-Za-z0-9.-]{1,253}$")   # a NovrSOC sender, verified at Brevo
    mail_from_name: str = Field(default="NovrSOC", max_length=80)
    # Operational mailbox that receives SOC notifications in addition to the analysts' in-app notifications.
    soc_notify_email: str = Field(default="", pattern=r"^$|^[^@\s]{1,64}@[A-Za-z0-9.-]{1,253}$")
    # Credential vault: 32 random bytes (base64) in a file outside the database (mode 0400). Empty = vault unconfigured.
    vault_key_file: str = ""
    vault_key_id: str = Field(default="v1", pattern=r"^[A-Za-z0-9._-]{1,64}$")
    # Email Security DNS checks over DNS-over-HTTPS (JSON API). Empty = not configured.
    doh_url: str = Field(default="", pattern=r"^$|^https://[A-Za-z0-9.-]{1,253}(/[A-Za-z0-9._/-]*)?$")
    # Microsoft Graph connector (one multi-tenant app; only the customer's tenant id is stored). Secret from a FILE.
    m365_client_id: str = Field(default="", pattern=r"^$|^[0-9a-fA-F-]{36}$")
    m365_client_secret_file: str = ""
    # Google Workspace connector: a service-account JSON key FILE (domain-wide delegation, Reports API read-only scope).
    google_workspace_sa_key_file: str = ""
    # How often the connector worker collects each connected API connector (minutes).
    connector_interval_minutes: int = Field(default=15, ge=5, le=1440)
    # How often Brand Protection monitoring and email-domain authentication checks run per subject / domain (hours).
    protection_interval_hours: int = Field(default=24, ge=1, le=168)
    # The number of NovrSOC-operated Wazuh rules the owner expects in the verified catalogue.
    expected_rule_count: int = Field(default=16, ge=1, le=500)

    @field_validator("database_url")
    @classmethod
    def _db_scheme(cls, v: SecretStr) -> SecretStr:
        if not v.get_secret_value().startswith("postgresql+psycopg://"):
            raise ConfigError("NOVRSOC_DATABASE_URL must use the postgresql+psycopg:// scheme")
        return v

    @property
    def platform_host_set(self) -> frozenset[str]:
        return frozenset(h.strip() for h in self.platform_hosts.split(",") if h.strip())

    @property
    def collection_groups(self) -> frozenset[str]:
        return frozenset(g.strip() for g in self.wazuh_collection_groups.split(",") if g.strip())

    @property
    def database_host(self) -> str:
        return (urlsplit(self.database_url.get_secret_value().replace("+psycopg", "")).hostname or "").lower()

    @model_validator(mode="after")
    def _guards(self) -> "Settings":
        prod_hosts = {h.strip().lower() for h in self.production_database_hosts.split(",") if h.strip()}
        if self.database_host in prod_hosts and self.env != "production":
            raise ConfigError("NOVRSOC_DATABASE_URL names a production database host but NOVRSOC_ENV is not production")
        if self.env in ("development", "test") and self.database_host not in LOOPBACK_HOSTS:
            raise ConfigError("NOVRSOC_DATABASE_URL must point at a loopback host in development/test")
        if self.env == "production" and not self.session_cookie_secure:
            raise ConfigError("NOVRSOC_SESSION_COOKIE_SECURE must be true in production")
        if self.wazuh_mode == "local_fixture" and self.env not in ("development", "test"):
            raise ConfigError("NOVRSOC_WAZUH_MODE=local_fixture is only allowed in development/test")
        if self.nhai_backend == "test_adapter" and self.env not in ("development", "test"):
            raise ConfigError("NOVRSOC_NHAI_BACKEND=test_adapter is only allowed in development/test")
        if self.vms_scanning == "local_test_targets" and self.env not in ("development", "test"):
            raise ConfigError("NOVRSOC_VMS_SCANNING=local_test_targets is only allowed in development/test")
        if self.brand_resolver == "test_adapter" and self.env not in ("development", "test"):
            raise ConfigError("NOVRSOC_BRAND_RESOLVER=test_adapter is only allowed in development/test")
        if self.env == "production" and self.trust_forwarded_host:
            raise ConfigError("NOVRSOC_TRUST_FORWARDED_HOST is a development setting: production nginx passes the real Host")
        if self.env == "production" and self.public_scheme != "https":
            raise ConfigError("NOVRSOC_PUBLIC_SCHEME must be https in production")
        # The login, MFA and public-endpoint limits are the only brake on password spraying and code guessing across
        # accounts. Tests switch them off through their own settings object; production cannot be started that way.
        if self.env == "production" and not self.rate_limits_enabled:
            raise ConfigError("NOVRSOC_RATE_LIMITS_ENABLED must be true in production (sign-in, MFA and public-endpoint limits)")
        # Requiring a second factor without a vault key would lock every required role out (the secret cannot be sealed).
        if self.env == "production" and self.mfa_required_roles.strip() and not self.vault_key_file.strip():
            raise ConfigError("NOVRSOC_MFA_REQUIRED_ROLES needs NOVRSOC_VAULT_KEY_FILE: without the vault key nobody can enrol")
        if self.docs_enabled is None:
            self.docs_enabled = self.env != "production"
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
