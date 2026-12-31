// GENERATED from packages/contracts/openapi/novrsoc-contracts.v1.json by scripts/check-api-types.mjs. Do not edit.
// Regenerate: npm run api:types (after scripts/contracts/export.py).

export type paths = Record<string, never>;
export type webhooks = Record<string, never>;
export interface components {
    schemas: {
        /**
         * ActionType
         * @enum {string}
         */
        ActionType: "enrich_iocs" | "notify_email" | "notify_ciso" | "create_task" | "block_ip" | "isolate_agent" | "disable_account" | "gather_evidence" | "request_analysis" | "verify";
        /** ActorDetail */
        ActorDetail: {
            actor: components["schemas"]["ThreatActorView"];
            /**
             * Advisories
             * @default []
             */
            advisories: components["schemas"]["AdvisoryView"][];
            /**
             * Indicators
             * @default []
             */
            indicators: components["schemas"]["IndicatorRecord"][];
            /**
             * Revisions
             * @default []
             */
            revisions: components["schemas"]["RevisionView"][];
        };
        /** ActorLinkCreate */
        ActorLinkCreate: {
            /**
             * Association
             * @enum {string}
             */
            association: "verified" | "suspected";
            /**
             * Link Type
             * @enum {string}
             */
            link_type: "indicator" | "cve" | "case" | "alert" | "asset";
            /** Rationale */
            rationale: string;
            /** Ref Id */
            ref_id: string;
        };
        /** ActorLinkView */
        ActorLinkView: {
            /**
             * Association
             * @enum {string}
             */
            association: "verified" | "suspected";
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Created Label */
            created_label: string;
            /**
             * Exists
             * @description False when the linked record is no longer visible in this organization
             */
            exists: boolean;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Link Type
             * @enum {string}
             */
            link_type: "indicator" | "cve" | "case" | "alert" | "asset";
            /** Rationale */
            rationale: string;
            /** Ref Id */
            ref_id: string;
        };
        /** ActorRef */
        ActorRef: {
            /**
             * Id
             * @default null
             */
            id: string | null;
            /**
             * Label
             * @default
             */
            label: string;
            /**
             * Type
             * @enum {string}
             */
            type: "user" | "service" | "system";
        };
        /** ActorSource */
        ActorSource: {
            /** Name */
            name: string;
            /**
             * Published
             * @default null
             */
            published: string | null;
            /**
             * Url
             * @default
             */
            url: string;
        };
        /** AdminOrg */
        AdminOrg: {
            /**
             * Archived At
             * @default null
             */
            archived_at: string | null;
            /**
             * Contact Email
             * @default
             */
            contact_email: string;
            /**
             * Contact Name
             * @default
             */
            contact_name: string;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "platform" | "client";
            /** Name */
            name: string;
            /**
             * Notes
             * @default
             */
            notes: string;
            /** Slug */
            slug: string;
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "suspended" | "archived";
            /**
             * Status Reason
             * @default
             */
            status_reason: string;
            /**
             * Timezone
             * @default UTC
             */
            timezone: string;
            /**
             * Updated At
             * @default null
             */
            updated_at: string | null;
        };
        /** AdminOrgCreate */
        AdminOrgCreate: {
            /**
             * Contact Email
             * @default
             */
            contact_email: string;
            /**
             * Contact Name
             * @default
             */
            contact_name: string;
            /** Name */
            name: string;
            /** Slug */
            slug: string;
            /**
             * Timezone
             * @default UTC
             */
            timezone: string;
        };
        /** AdminOrgList */
        AdminOrgList: {
            /** Items */
            items: components["schemas"]["AdminOrg"][];
        };
        /** AdminUser */
        AdminUser: {
            /**
             * Access Scope
             * @enum {string}
             */
            access_scope: "home" | "operations" | "reporting";
            /** Display Name */
            display_name: string;
            /** Email */
            email: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Login At
             * @default null
             */
            last_login_at: string | null;
            /** Locked */
            locked: boolean;
            /**
             * Role
             * @enum {string}
             */
            role: "super_admin" | "soc_manager" | "analyst" | "executive" | "portal_user" | "client_admin";
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "disabled";
        };
        /** AdminUserCreate */
        AdminUserCreate: {
            /**
             * Access Scope
             * @default home
             * @enum {string}
             */
            access_scope: "home" | "operations" | "reporting";
            /**
             * Display Name
             * @default
             */
            display_name: string;
            /** Email */
            email: string;
            /**
             * Role
             * @enum {string}
             */
            role: "super_admin" | "soc_manager" | "analyst" | "executive" | "portal_user" | "client_admin";
        };
        /**
         * AdminUserCreated
         * @description The temporary password is shown ONCE, here; it is stored only as a hash.
         */
        AdminUserCreated: {
            /** Temporary Password */
            temporary_password: string;
            user: components["schemas"]["AdminUser"];
        };
        /** AdminUserList */
        AdminUserList: {
            /** Items */
            items: components["schemas"]["AdminUser"][];
        };
        /** AdoptResult */
        AdoptResult: {
            /**
             * Assets
             * @description host id to inventory asset id
             */
            assets: {
                [key: string]: string;
            };
            /** Created */
            created: number;
            /** Linked */
            linked: number;
        };
        /** AdvisoryAck */
        AdvisoryAck: {
            /**
             * Assignee
             * @default
             */
            assignee: string;
            /**
             * Due At
             * @default null
             */
            due_at: string | null;
        };
        /** AdvisoryCreate */
        AdvisoryCreate: {
            /** Action */
            action: string;
            /** Evidence Ids */
            evidence_ids?: string[];
            /** Impact */
            impact: string;
            /**
             * Mitigation
             * @default
             */
            mitigation: string;
            /**
             * Recommended Owner
             * @default
             */
            recommended_owner: string;
            /** Subject Id */
            subject_id: string;
            /**
             * Title
             * @default
             */
            title: string;
            /**
             * Urgency
             * @default normal
             * @enum {string}
             */
            urgency: "critical" | "high" | "normal";
            /**
             * Urgency Reason
             * @default
             */
            urgency_reason: string;
        };
        /** AdvisoryCveContext */
        AdvisoryCveContext: {
            /** Cve Id */
            cve_id: string;
            /**
             * Cvss V3
             * @default null
             */
            cvss_v3: number | null;
            /**
             * Epss
             * @default null
             */
            epss: number | null;
            /**
             * Kev
             * @default false
             */
            kev: boolean;
            /**
             * Open Findings
             * @default 0
             */
            open_findings: number;
        };
        /** AdvisoryEdit */
        AdvisoryEdit: {
            /**
             * Action
             * @default null
             */
            action: string | null;
            /**
             * Impact
             * @default null
             */
            impact: string | null;
            /**
             * Mitigation
             * @default null
             */
            mitigation: string | null;
            /**
             * Recommended Owner
             * @default null
             */
            recommended_owner: string | null;
            /**
             * Title
             * @default null
             */
            title: string | null;
            /**
             * Urgency
             * @default null
             */
            urgency: ("critical" | "high" | "normal") | null;
            /**
             * Urgency Reason
             * @default null
             */
            urgency_reason: string | null;
        };
        /** AdvisoryLinkCreate */
        AdvisoryLinkCreate: {
            /**
             * Link Type
             * @enum {string}
             */
            link_type: "indicator" | "actor";
            /** Rationale */
            rationale: string;
            /**
             * Ref Id
             * Format: uuid
             */
            ref_id: string;
        };
        /** AdvisoryLinkView */
        AdvisoryLinkView: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Created Label */
            created_label: string;
            /** Exists */
            exists: boolean;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Label
             * @description The indicator value or the actor name, when visible here
             */
            label: string;
            /**
             * Link Type
             * @enum {string}
             */
            link_type: "indicator" | "actor";
            /** Rationale */
            rationale: string;
            /**
             * Ref Id
             * Format: uuid
             */
            ref_id: string;
        };
        /** AdvisoryList */
        AdvisoryList: {
            /** Items */
            items: components["schemas"]["AdvisoryView"][];
        };
        /** AdvisoryRetract */
        AdvisoryRetract: {
            /** Reason */
            reason: string;
        };
        /**
         * AdvisoryUpsert
         * @description A threat advisory. Recorded from a cited publication or a STIX 2.1 report; NovrSOC never writes one on its own.
         */
        AdvisoryUpsert: {
            /**
             * Affected Products
             * @default []
             */
            affected_products: string[];
            /**
             * Analyst Notes
             * @default
             */
            analyst_notes: string;
            /**
             * Confidence
             * @default null
             */
            confidence: number | null;
            /**
             * Cves
             * @default []
             */
            cves: string[];
            /**
             * Description
             * @default
             */
            description: string;
            /**
             * External References
             * @default []
             */
            external_references: components["schemas"]["ExternalReference"][];
            /**
             * Modified At
             * @default null
             */
            modified_at: string | null;
            /**
             * Published At
             * @default null
             */
            published_at: string | null;
            /** Publisher */
            publisher: string;
            /** Reference */
            reference: string;
            /**
             * Severity
             * @default null
             */
            severity: ("low" | "medium" | "high" | "critical") | null;
            /**
             * Shared
             * @description Platform organization only: readable by every client organization; TLP clear or green only
             * @default false
             */
            shared: boolean;
            /**
             * Source
             * @default manual
             */
            source: string;
            /**
             * Status
             * @default active
             * @enum {string}
             */
            status: "active" | "withdrawn";
            /** Title */
            title: string;
            /** @default amber */
            tlp: components["schemas"]["Tlp"];
        };
        /** AdvisoryView */
        AdvisoryView: {
            /**
             * Affected Products
             * @default []
             */
            affected_products: string[];
            /**
             * Analyst Notes
             * @default
             */
            analyst_notes: string;
            /**
             * Central
             * @default false
             */
            central: boolean;
            /**
             * Confidence
             * @default null
             */
            confidence: number | null;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Created Label */
            created_label: string;
            /**
             * Cve Context
             * @default []
             */
            cve_context: components["schemas"]["AdvisoryCveContext"][];
            /**
             * Cves
             * @default []
             */
            cves: string[];
            /**
             * Description
             * @default
             */
            description: string;
            /**
             * External References
             * @default []
             */
            external_references: components["schemas"]["ExternalReference"][];
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Links
             * @default []
             */
            links: components["schemas"]["AdvisoryLinkView"][];
            /**
             * Modified At
             * @default null
             */
            modified_at: string | null;
            /**
             * Published At
             * @default null
             */
            published_at: string | null;
            /** Publisher */
            publisher: string;
            /** Reference */
            reference: string;
            /** Revision */
            revision: number;
            /**
             * Severity
             * @default null
             */
            severity: ("low" | "medium" | "high" | "critical") | null;
            /**
             * Shared
             * @description Platform organization only: readable by every client organization; TLP clear or green only
             * @default false
             */
            shared: boolean;
            /**
             * Source
             * @default manual
             */
            source: string;
            /**
             * Source Ref
             * @default
             */
            source_ref: string;
            /**
             * Status
             * @default active
             * @enum {string}
             */
            status: "active" | "withdrawn";
            /**
             * Stix Id
             * @default null
             */
            stix_id: string | null;
            /** Title */
            title: string;
            /** @default amber */
            tlp: components["schemas"]["Tlp"];
            /**
             * Updated At
             * Format: date-time
             */
            updated_at: string;
        };
        /**
         * AgentEnrollmentRequest
         * @description Sent by the installer running on the endpoint (public; the ticket is the only key).
         */
        AgentEnrollmentRequest: {
            /** @default null */
            device: components["schemas"]["DeviceEvidence"] | null;
            /** Hostname */
            hostname: string;
            /**
             * Os
             * @enum {string}
             */
            os: "windows" | "linux" | "macos";
            /** Ticket */
            ticket: string;
        };
        /** AgentEnrollmentResult */
        AgentEnrollmentResult: {
            /** Agent Id */
            agent_id: string;
            /**
             * Key
             * @description The agent's key, imported by the installer; returned once over TLS and never stored by NovrSOC
             */
            key: string;
            /** Name */
            name: string;
        };
        /** AgentEnrollmentStatus */
        AgentEnrollmentStatus: {
            /**
             * Agent Version
             * @default null
             */
            agent_version: string | null;
            /** Available */
            available: boolean;
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * Enrolled Agents
             * @default 0
             */
            enrolled_agents: number;
            /**
             * Manager Version
             * @default null
             */
            manager_version: string | null;
            /**
             * Open Tickets
             * @default 0
             */
            open_tickets: number;
        };
        /** AgentEnrollmentTicket */
        AgentEnrollmentTicket: {
            /**
             * Agent Id
             * @default null
             */
            agent_id: string | null;
            /**
             * Asset Id
             * @default null
             */
            asset_id: string | null;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Created Label */
            created_label: string;
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /**
             * Hostname
             * @default null
             */
            hostname: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Max Uses */
            max_uses: number;
            /**
             * Network Requested
             * @default false
             */
            network_requested: boolean;
            /**
             * Os
             * @enum {string}
             */
            os: "windows" | "linux" | "macos" | "any";
            /**
             * State
             * @enum {string}
             */
            state: "open" | "used_up" | "expired" | "revoked";
            /** Uses */
            uses: number;
        };
        /** AgentEnrollmentTicketList */
        AgentEnrollmentTicketList: {
            /** Items */
            items: components["schemas"]["AgentEnrollmentTicket"][];
        };
        /** AgentGroupView */
        AgentGroupView: {
            /**
             * Created At
             * @default null
             */
            created_at: string | null;
            /**
             * Group Name
             * @description Shown only to the organization and NovrSOC administrators
             * @default null
             */
            group_name: string | null;
            /**
             * Manager Detail
             * @default
             */
            manager_detail: string;
            /**
             * On Manager
             * @description Whether the group exists on the NovrSIEM manager (null: not checked)
             * @default null
             */
            on_manager: boolean | null;
            /** Provisioned */
            provisioned: boolean;
        };
        /** AgentSilence */
        AgentSilence: {
            /** Agent Name */
            agent_name: string;
            /** Alerts 30D */
            alerts_30d: number;
            /**
             * Last Alert At
             * Format: date-time
             */
            last_alert_at: string;
        };
        /** AiActivityList */
        AiActivityList: {
            /** Items */
            items: components["schemas"]["AiActivityView"][];
            /**
             * Note
             * @default AI analysis only. Nothing listed here executed a response action; execution is recorded by the SOAR engine.
             */
            note: string;
        };
        /** AiActivityView */
        AiActivityView: {
            actor: components["schemas"]["ActorRef"];
            /**
             * Details
             * @default {}
             */
            details: {
                [key: string]: unknown;
            };
            /** Id */
            id: number;
            /**
             * Kind
             * @enum {string}
             */
            kind: "analysis_requested" | "analysis_completed" | "analysis_failed" | "recommendation" | "proposed_action" | "review" | "chat_question" | "chat_answer" | "chat_refused";
            /** Model */
            model: string;
            /** Module */
            module: string;
            /**
             * Nhai Job Id
             * @default null
             */
            nhai_job_id: string | null;
            /**
             * Occurred At
             * Format: date-time
             */
            occurred_at: string;
            /**
             * Outcome
             * @enum {string}
             */
            outcome: "success" | "failure" | "pending" | "refused";
            /** Subject Id */
            subject_id: string;
            /** Subject Type */
            subject_type: string;
            /** Summary */
            summary: string;
            /** Task */
            task: string;
        };
        /** AlertAnalytics */
        AlertAnalytics: {
            /**
             * Bucket
             * @enum {string}
             */
            bucket: "day" | "week";
            /** By Severity */
            by_severity: {
                [key: string]: number;
            };
            /** By Status */
            by_status: {
                [key: string]: number;
            };
            /** Days */
            days: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /**
             * Notes
             * @default []
             */
            notes: string[];
            /**
             * Previous Total
             * @description Alerts in the equally long period before this one
             */
            previous_total: number;
            /** Top Rules */
            top_rules: components["schemas"]["RuleCount"][];
            /** Total */
            total: number;
            /** Trend */
            trend: components["schemas"]["TrendBucket"][];
        };
        /** AlertClassification */
        AlertClassification: {
            /** Id */
            id: string;
            /**
             * Log Source Id
             * @default null
             */
            log_source_id: string | null;
            /**
             * Org Id
             * @default null
             */
            org_id: string | null;
            /**
             * Org Slug
             * @default null
             */
            org_slug: string | null;
            /**
             * Reason
             * @description The quarantine reason (the same values ingest records)
             * @default null
             */
            reason: string | null;
            /**
             * Verdict
             * @description new: ingest would store it; duplicate: already stored for its organization; quarantine: no organization
             * @enum {string}
             */
            verdict: "new" | "duplicate" | "quarantine";
        };
        /**
         * AlertClassifyRequest
         * @description Dry run of ingest (historical backfill planning): the same ownership decision as ingest, nothing is stored.
         */
        AlertClassifyRequest: {
            /** Alerts */
            alerts: components["schemas"]["WazuhAlertIn"][];
        };
        /** AlertClassifyResult */
        AlertClassifyResult: {
            /**
             * Classified At
             * Format: date-time
             */
            classified_at: string;
            /** Items */
            items: components["schemas"]["AlertClassification"][];
        };
        /** AlertDetail */
        AlertDetail: {
            /** Agent Groups */
            agent_groups: string[];
            /** Agent Id */
            agent_id: string;
            /** Agent Name */
            agent_name: string;
            /**
             * Asset Id
             * @description Consolidation: the canonical asset of the alert's agent
             * @default null
             */
            asset_id: string | null;
            /**
             * Assignee Id
             * @default null
             */
            assignee_id: string | null;
            /**
             * Assignee Label
             * @default null
             */
            assignee_label: string | null;
            /**
             * Case Id
             * @description The case this alert is linked to, if any (the most recently linked one when several)
             * @default null
             */
            case_id: string | null;
            /** External Id */
            external_id: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Log Source Id
             * @description The registered syslog or agentless source the alert came from (events of the Wazuh manager, agent 000), if any
             * @default null
             */
            log_source_id: string | null;
            /**
             * Log Source Name
             * @default null
             */
            log_source_name: string | null;
            /** Mitre Techniques */
            mitre_techniques: string[];
            /**
             * Observed At
             * Format: date-time
             */
            observed_at: string;
            /** Raw */
            raw: {
                [key: string]: unknown;
            };
            /**
             * Received At
             * Format: date-time
             */
            received_at: string;
            /** Rule Description */
            rule_description: string;
            /** Rule Id */
            rule_id: string;
            /** Rule Level */
            rule_level: number;
            severity: components["schemas"]["Severity"];
            /**
             * Source
             * @description wazuh and local_fixture: detections; microsoft_graph and google_workspace: promoted Email Security events
             * @enum {string}
             */
            source: "wazuh" | "local_fixture" | "microsoft_graph" | "google_workspace";
            /** Src Ip */
            src_ip: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "new" | "acknowledged" | "in_progress" | "closed";
            /** Status Reason */
            status_reason: string;
        };
        /**
         * AlertEvidence
         * @description The original alert document for one stored alert, as read from its source by the API (never by the browser).
         *     `source.state` says where it came from: `connected` (read live from the Wazuh indexer just now), `local_fixture`
         *     (the stored fixture copy, labelled), or an unavailable state with `document` null. Secrets are redacted.
         */
        AlertEvidence: {
            /**
             * Alert Id
             * Format: uuid
             */
            alert_id: string;
            /**
             * Document
             * @default null
             */
            document: {
                [key: string]: unknown;
            } | null;
            /** External Id */
            external_id: string;
            /**
             * Redacted
             * @default true
             */
            redacted: boolean;
            /**
             * Retrieved At
             * Format: date-time
             */
            retrieved_at: string;
            source: components["schemas"]["ConnectorState"];
        };
        /** AlertExplanationRequest */
        AlertExplanationRequest: {
            /**
             * Alert Id
             * Format: uuid
             */
            alert_id: string;
        };
        /** AlertIngestBatch */
        AlertIngestBatch: {
            /** Alerts */
            alerts: components["schemas"]["WazuhAlertIn"][];
            /**
             * Batch Id
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            batch_id: string;
        };
        /** AlertIngestResult */
        AlertIngestResult: {
            /** Accepted */
            accepted: number;
            /** Batch Id */
            batch_id: string;
            /** Duplicates */
            duplicates: number;
            /**
             * Durable
             * @default true
             * @constant
             */
            durable: true;
            /** Quarantined */
            quarantined: number;
            /**
             * Replayed
             * @description Phase 5: True when this batch_id was already acknowledged; the stored acknowledgement is returned and nothing is ingested again
             * @default false
             */
            replayed: boolean;
        };
        /** AlertList */
        AlertList: {
            /** Items */
            items: components["schemas"]["StoredAlert"][];
            /** Limit */
            limit: number;
            /** Offset */
            offset: number;
            /** Total */
            total: number;
        };
        /** AlertStatusUpdate */
        AlertStatusUpdate: {
            /**
             * Reason
             * @default
             */
            reason: string;
            /**
             * Status
             * @enum {string}
             */
            status: "new" | "acknowledged" | "in_progress" | "closed";
        };
        /**
         * AlertToCasePromotion
         * @description Analyst (cases:write) promotes stored alerts to a case. Dedupe key: (org, source, source_id).
         */
        AlertToCasePromotion: {
            /** Alert Ids */
            alert_ids: string[];
            /**
             * Assignee Id
             * @default null
             */
            assignee_id: string | null;
            severity: components["schemas"]["Severity"];
            /**
             * Source
             * @default alert
             */
            source: string;
            /**
             * Source Id
             * @description With org and source, the case dedupe key; a repeat returns the existing case
             */
            source_id: string;
            /**
             * Summary
             * @default
             */
            summary: string;
            /** Title */
            title: string;
        };
        /**
         * AnalyticsOverview
         * @description What the caller may see, in one response: each section is present only with its permission; the others say not_permitted.
         */
        AnalyticsOverview: {
            /** @default null */
            alerts: components["schemas"]["AlertAnalytics"] | null;
            /** @default null */
            assets: components["schemas"]["AssetAnalytics"] | null;
            /**
             * Bucket
             * @enum {string}
             */
            bucket: "day" | "week";
            /** @default null */
            cases: components["schemas"]["CaseAnalytics"] | null;
            /** Days */
            days: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /**
             * Notes
             * @default []
             */
            notes: string[];
            /** @default null */
            posture: components["schemas"]["PostureHistory"] | null;
            /** Sections */
            sections: components["schemas"]["OverviewSection"][];
            /** @default null */
            soar: components["schemas"]["SoarAnalytics"] | null;
            /** @default null */
            vulnerabilities: components["schemas"]["VulnerabilityAnalytics"] | null;
        };
        /** ApprovalDecision */
        ApprovalDecision: {
            /**
             * Approval Id
             * Format: uuid
             */
            approval_id: string;
            decided_by: components["schemas"]["ActorRef"];
            /**
             * Decision
             * @enum {string}
             */
            decision: "approve" | "reject";
            /** Reason */
            reason: string;
            /** @description Echoed from the request so self-approval is checked in the contract too */
            requested_by: components["schemas"]["ActorRef"];
        };
        /**
         * ApprovalDecisionRequest
         * @description The human decision. The decider is the signed-in user (never the requester).
         */
        ApprovalDecisionRequest: {
            /**
             * Decision
             * @enum {string}
             */
            decision: "approve" | "reject";
            /** Reason */
            reason: string;
        };
        /** ApprovalList */
        ApprovalList: {
            /** Items */
            items: components["schemas"]["ApprovalView"][];
        };
        /** ApprovalRequest */
        ApprovalRequest: {
            action: components["schemas"]["ActionType"];
            /**
             * Idempotency Key
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            idempotency_key: string;
            /** Justification */
            justification: string;
            requested_by: components["schemas"]["ActorRef"];
            /**
             * Run Id
             * Format: uuid
             */
            run_id: string;
            /** Step Key */
            step_key: string;
            /** Target */
            target: string;
        };
        /** ApprovalView */
        ApprovalView: {
            action: components["schemas"]["ActionType"];
            /**
             * Authorization
             * @default human
             * @enum {string}
             */
            authorization: "human" | "policy";
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** @default null */
            decided_by: components["schemas"]["ActorRef"] | null;
            /**
             * Decision
             * @default null
             */
            decision: ("approve" | "reject") | null;
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Justification */
            justification: string;
            /**
             * Reason
             * @default null
             */
            reason: string | null;
            requested_by: components["schemas"]["ActorRef"];
            /**
             * Run Id
             * Format: uuid
             */
            run_id: string;
            /** Step Key */
            step_key: string;
            /** Target */
            target: string;
        };
        /** Asset */
        Asset: {
            /**
             * Addresses
             * @default []
             */
            addresses: components["schemas"]["SiteScopedAddress"][];
            /** @default medium */
            criticality: components["schemas"]["Criticality"];
            /** Display Name */
            display_name: string;
            /** @default unknown */
            exposure: components["schemas"]["Exposure"];
            /**
             * Fqdns
             * @default []
             */
            fqdns: string[];
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "host" | "domain" | "web_application" | "network_device" | "cloud_resource";
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
            /**
             * Sources
             * @default []
             */
            sources: components["schemas"]["AssetSourceLink"][];
            /**
             * Tags
             * @default []
             */
            tags: string[];
        };
        /** AssetAlertRef */
        AssetAlertRef: {
            /**
             * Case Id
             * @default null
             */
            case_id: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Observed At
             * Format: date-time
             */
            observed_at: string;
            /** Rule Description */
            rule_description: string;
            /** Rule Id */
            rule_id: string;
            /** Severity */
            severity: string;
            /** Source */
            source: string;
            /** Status */
            status: string;
        };
        /** AssetAnalytics */
        AssetAnalytics: {
            /**
             * Bucket
             * @enum {string}
             */
            bucket: "day" | "week";
            /** By Classification */
            by_classification: {
                [key: string]: number;
            };
            /** By Criticality */
            by_criticality: {
                [key: string]: number;
            };
            /** By Exposure */
            by_exposure: {
                [key: string]: number;
            };
            /** By Kind */
            by_kind: {
                [key: string]: number;
            };
            /** Days */
            days: number;
            /** Discovered Trend */
            discovered_trend: components["schemas"]["TrendBucket"][];
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Never Seen Recently */
            never_seen_recently: number;
            /**
             * Notes
             * @default []
             */
            notes: string[];
            /** Seen Last 7 Days */
            seen_last_7_days: number;
            /** Total */
            total: number;
        };
        /** AssetCaseRef */
        AssetCaseRef: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Reference */
            reference: string;
            /** Severity */
            severity: string;
            /** Status */
            status: string;
            /** Title */
            title: string;
        };
        /** AssetCreate */
        AssetCreate: {
            /**
             * Classification
             * @default unclassified
             * @enum {string}
             */
            classification: "server" | "workstation" | "network" | "domain" | "web" | "cloud" | "iot" | "unclassified";
            /**
             * Criticality
             * @default medium
             * @enum {string}
             */
            criticality: "low" | "medium" | "high" | "critical";
            /** Display Name */
            display_name: string;
            /**
             * Exposure
             * @default unknown
             * @enum {string}
             */
            exposure: "internet_facing" | "internal" | "unknown";
            /**
             * Fqdn
             * @default null
             */
            fqdn: string | null;
            /**
             * Hostname
             * @default null
             */
            hostname: string | null;
            /**
             * Ip
             * @default null
             */
            ip: string | null;
            /**
             * Kind
             * @enum {string}
             */
            kind: "host" | "domain" | "web_application" | "network_device" | "cloud_resource";
            /**
             * Owner
             * @default
             */
            owner: string;
            /**
             * Site Id
             * @default null
             */
            site_id: string | null;
            /**
             * Tags
             * @default []
             */
            tags: string[];
        };
        /** AssetDetail */
        AssetDetail: {
            /** Alerts */
            alerts: components["schemas"]["AssetAlertRef"][];
            asset: components["schemas"]["AssetSummary"];
            /** Cases */
            cases: components["schemas"]["AssetCaseRef"][];
            /**
             * Cnii
             * @default null
             */
            cnii: {
                [key: string]: unknown;
            } | null;
            /**
             * Detection Note
             * @description How Wazuh vulnerability detection and VMS findings relate on this asset
             */
            detection_note: string;
            /** Events */
            events: components["schemas"]["AssetEventView"][];
            /** Findings */
            findings: components["schemas"]["AssetFindingRef"][];
            /** Identifiers */
            identifiers: components["schemas"]["AssetIdentifierView"][];
            /** Intel */
            intel: components["schemas"]["AssetIntelRef"][];
            /**
             * Nhai Jobs
             * @default []
             */
            nhai_jobs: components["schemas"]["NhaiJob"][];
            /** Services */
            services: components["schemas"]["AssetServiceView"][];
            /** Soar Runs */
            soar_runs: components["schemas"]["AssetSoarRef"][];
            /** Trend */
            trend: components["schemas"]["AssetTrendPoint"][];
            /** @default null */
            wazuh: components["schemas"]["WazuhAgentContext"] | null;
        };
        /** AssetEventView */
        AssetEventView: {
            /** Actor Label */
            actor_label: string;
            /**
             * Details
             * @default {}
             */
            details: {
                [key: string]: unknown;
            };
            /** Id */
            id: number;
            /**
             * Kind
             * @enum {string}
             */
            kind: "discovered" | "identifier_added" | "identifier_conflict" | "updated" | "service_seen" | "merged" | "retired" | "reclassified";
            /**
             * Occurred At
             * Format: date-time
             */
            occurred_at: string;
            /** Source */
            source: string;
        };
        /** AssetFindingRef */
        AssetFindingRef: {
            /**
             * Cves
             * @default []
             */
            cves: string[];
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            /**
             * Port
             * @default null
             */
            port: number | null;
            /** Priority */
            priority: string;
            /** Risk Score */
            risk_score: number;
            /** Severity */
            severity: string;
            /** Status */
            status: string;
            /** Title */
            title: string;
        };
        /** AssetIdentifierView */
        AssetIdentifierView: {
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "wazuh_agent" | "hostname" | "fqdn" | "ip" | "mac" | "domain" | "url" | "cloud_id" | "serial";
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            /**
             * Site Key
             * @default
             */
            site_key: string;
            /** Sources */
            sources: string[];
            /** Value */
            value: string;
        };
        /** AssetIntelRef */
        AssetIntelRef: {
            /**
             * Alert Id
             * Format: uuid
             */
            alert_id: string;
            /** Confidence */
            confidence: number;
            /** Indicator Type */
            indicator_type: string;
            /** Indicator Value */
            indicator_value: string;
            /**
             * Match Id
             * Format: uuid
             */
            match_id: string;
            /**
             * Matched At
             * Format: date-time
             */
            matched_at: string;
            /** Verdict */
            verdict: string;
        };
        /** AssetList */
        AssetList: {
            /**
             * By Criticality
             * @default {}
             */
            by_criticality: {
                [key: string]: number;
            };
            /**
             * By Kind
             * @default {}
             */
            by_kind: {
                [key: string]: number;
            };
            /**
             * By Monitoring
             * @default {}
             */
            by_monitoring: {
                [key: string]: number;
            };
            /** Items */
            items: components["schemas"]["AssetSummary"][];
            /** Limit */
            limit: number;
            /** Offset */
            offset: number;
            /** Total */
            total: number;
        };
        /**
         * AssetMerge
         * @description Merge `source_asset_id` INTO the asset in the path: identifiers, services, findings and alerts move; the source
         *     asset is retired with merged_into set. Audited; cannot be undone automatically.
         */
        AssetMerge: {
            /** Reason */
            reason: string;
            /**
             * Source Asset Id
             * Format: uuid
             */
            source_asset_id: string;
        };
        /** AssetMonitoring */
        AssetMonitoring: {
            /**
             * Cnii Designated
             * @default false
             */
            cnii_designated: boolean;
            /**
             * Last Vms Scan At
             * @default null
             */
            last_vms_scan_at: string | null;
            /**
             * State
             * @description monitored: a Wazuh agent AND a VMS scan in 30 days; partial: one of them; unmonitored: neither
             * @enum {string}
             */
            state: "monitored" | "partial" | "unmonitored";
            /**
             * Wazuh Agent Id
             * @default null
             */
            wazuh_agent_id: string | null;
        };
        /** AssetRetire */
        AssetRetire: {
            /** Reason */
            reason: string;
        };
        /** AssetServiceRow */
        AssetServiceRow: {
            /**
             * Last Seen At
             * @default null
             */
            last_seen_at: string | null;
            /**
             * Name
             * @default
             */
            name: string;
            /** Port */
            port: number;
            /**
             * Product
             * @default
             */
            product: string;
            /** Protocol */
            protocol: string;
            /**
             * Source
             * @default
             */
            source: string;
            /**
             * Version
             * @default
             */
            version: string;
        };
        /** AssetServiceView */
        AssetServiceView: {
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            /** Name */
            name: string;
            /** Port */
            port: number;
            /** Product */
            product: string;
            /** Protocol */
            protocol: string;
            /** Source */
            source: string;
            /** Version */
            version: string;
        };
        /** AssetSoarRef */
        AssetSoarRef: {
            /**
             * Case Id
             * Format: uuid
             */
            case_id: string;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Mode */
            mode: string;
            /** Playbook Name */
            playbook_name: string;
            /**
             * Run Id
             * Format: uuid
             */
            run_id: string;
            /** State */
            state: string;
        };
        /** AssetSourceLink */
        AssetSourceLink: {
            /**
             * External Id
             * @description e.g. Wazuh agent id '003' (unique per manager+org)
             */
            external_id: string;
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            type: components["schemas"]["AssetSourceType"];
        };
        /**
         * AssetSourceType
         * @enum {string}
         */
        AssetSourceType: "wazuh_agent" | "scanner_observation" | "collector_discovery" | "import";
        /** AssetSummary */
        AssetSummary: {
            /**
             * Classification
             * @enum {string}
             */
            classification: "server" | "workstation" | "network" | "domain" | "web" | "cloud" | "iot" | "unclassified";
            /**
             * Critical Findings
             * @default 0
             */
            critical_findings: number;
            /**
             * Criticality
             * @enum {string}
             */
            criticality: "low" | "medium" | "high" | "critical";
            /** Display Name */
            display_name: string;
            /**
             * Exposure
             * @enum {string}
             */
            exposure: "internet_facing" | "internal" | "unknown";
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /**
             * Fqdn
             * @default null
             */
            fqdn: string | null;
            /**
             * Hostname
             * @default null
             */
            hostname: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "host" | "domain" | "web_application" | "network_device" | "cloud_resource";
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            /**
             * Merged Into
             * @default null
             */
            merged_into: string | null;
            monitoring: components["schemas"]["AssetMonitoring"];
            /**
             * Open Alerts
             * @default 0
             */
            open_alerts: number;
            /**
             * Open Findings
             * @default 0
             */
            open_findings: number;
            /**
             * Os Name
             * @default null
             */
            os_name: string | null;
            /**
             * Os Platform
             * @default null
             */
            os_platform: string | null;
            /**
             * Os Version
             * @default null
             */
            os_version: string | null;
            /** Owner */
            owner: string;
            /**
             * Primary Ip
             * @default null
             */
            primary_ip: string | null;
            /**
             * Site Id
             * @default null
             */
            site_id: string | null;
            /**
             * Site Name
             * @default null
             */
            site_name: string | null;
            /**
             * Sources
             * @default []
             */
            sources: string[];
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "retired";
            /**
             * Tags
             * @default []
             */
            tags: string[];
        };
        /** AssetSummaryRequest */
        AssetSummaryRequest: {
            /**
             * Asset Id
             * Format: uuid
             */
            asset_id: string;
        };
        /** AssetSyncStatus */
        AssetSyncStatus: {
            /**
             * Failures Since Success
             * @default 0
             */
            failures_since_success: number;
            /**
             * Interval Minutes
             * @description The platform's scheduled Wazuh sync interval (15 minutes by default)
             */
            interval_minutes: number;
            /**
             * Last Detail
             * @default
             */
            last_detail: string;
            /**
             * Last Duration Ms
             * @default null
             */
            last_duration_ms: number | null;
            /**
             * Last Outcome
             * @default null
             */
            last_outcome: string | null;
            /**
             * Last Run At
             * @default null
             */
            last_run_at: string | null;
            /**
             * Last Success At
             * @default null
             */
            last_success_at: string | null;
            /**
             * Next Due At
             * @default null
             */
            next_due_at: string | null;
            /**
             * Stale
             * @description No successful sync within two intervals: endpoint data may be out of date
             * @default true
             */
            stale: boolean;
        };
        /** AssetTrendPoint */
        AssetTrendPoint: {
            /** Alerts */
            alerts: number;
            /** New Findings */
            new_findings: number;
            /** Resolved Findings */
            resolved_findings: number;
            /**
             * Week Start
             * Format: date
             */
            week_start: string;
        };
        /** AssetUpdate */
        AssetUpdate: {
            /**
             * Classification
             * @default null
             */
            classification: ("server" | "workstation" | "network" | "domain" | "web" | "cloud" | "iot" | "unclassified") | null;
            /**
             * Criticality
             * @default null
             */
            criticality: ("low" | "medium" | "high" | "critical") | null;
            /**
             * Display Name
             * @default null
             */
            display_name: string | null;
            /**
             * Exposure
             * @default null
             */
            exposure: ("internet_facing" | "internal" | "unknown") | null;
            /**
             * Owner
             * @default null
             */
            owner: string | null;
            /**
             * Site Id
             * @default null
             */
            site_id: string | null;
            /**
             * Tags
             * @default null
             */
            tags: string[] | null;
        };
        /** AssetVlmDetail */
        AssetVlmDetail: {
            /** Addresses */
            addresses: string[];
            /** By Priority */
            by_priority: {
                [key: string]: number;
            };
            /**
             * Credentialed
             * @default false
             */
            credentialed: boolean;
            /** Criticality */
            criticality: string;
            /** Display Name */
            display_name: string;
            /**
             * Enrollment
             * @default
             */
            enrollment: string;
            /** Exposure */
            exposure: string;
            /** Findings */
            findings: string[];
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Kind */
            kind: string;
            /**
             * Last Scanned At
             * @default null
             */
            last_scanned_at: string | null;
            /** Open Findings */
            open_findings: number;
            /** Services */
            services: components["schemas"]["AssetServiceRow"][];
            /** Sources */
            sources: string[];
        };
        /**
         * AssignmentRequest
         * @description Assign (or, with null, unassign) an alert or a case. The assignee must be a member of the organization.
         */
        AssignmentRequest: {
            /**
             * Assignee Id
             * @default null
             */
            assignee_id: string | null;
            /**
             * Note
             * @default
             */
            note: string;
        };
        /** AuditEvent */
        AuditEvent: {
            /** Action */
            action: string;
            /** Actor Id */
            actor_id: string | null;
            /** Actor Label */
            actor_label: string;
            /**
             * Actor Type
             * @enum {string}
             */
            actor_type: "user" | "service" | "system";
            /**
             * Details
             * @description Consolidation: the event's recorded details (never secrets)
             * @default {}
             */
            details: {
                [key: string]: unknown;
            };
            /** Id */
            id: number;
            /**
             * Occurred At
             * Format: date-time
             */
            occurred_at: string;
            /** Org Id */
            org_id: string | null;
            /**
             * Outcome
             * @enum {string}
             */
            outcome: "success" | "denied" | "failure";
            /** Request Id */
            request_id: string;
            /** Resource Id */
            resource_id: string;
            /** Resource Type */
            resource_type: string;
        };
        /** AuditEventList */
        AuditEventList: {
            /** Items */
            items: components["schemas"]["AuditEvent"][];
            /**
             * Total
             * @default null
             */
            total: number | null;
        };
        /**
         * AutomationDecision
         * @enum {string}
         */
        AutomationDecision: "case_created" | "case_joined" | "run_started" | "skipped_emergency_stop" | "skipped_limit" | "skipped_severity" | "failed" | "suppressed" | "threshold_pending" | "case_reopened" | "case_escalated" | "run_duplicate";
        /** AutomationEventList */
        AutomationEventList: {
            /** Case Creation */
            case_creation: boolean;
            /** Enabled */
            enabled: boolean;
            /** Items */
            items: components["schemas"]["AutomationEventView"][];
            /**
             * Since
             * @default null
             */
            since: string | null;
        };
        /**
         * AutomationEventView
         * @description One decision NovrSOAR automation took for one new alert (and playbook, when one matched).
         */
        AutomationEventView: {
            /**
             * Alert Id
             * Format: uuid
             */
            alert_id: string;
            /**
             * Case Id
             * @default null
             */
            case_id: string | null;
            /** Confidence */
            confidence: number;
            /**
             * Confidence Factors
             * @default []
             */
            confidence_factors: string[];
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            decision: components["schemas"]["AutomationDecision"];
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Playbook Name
             * @default
             */
            playbook_name: string;
            /**
             * Run Id
             * @default null
             */
            run_id: string | null;
        };
        /**
         * BackupAgentReport
         * @description Backup agent -> API, authenticated by its service identity (replaces the unauthenticated legacy route).
         */
        BackupAgentReport: {
            job: components["schemas"]["BackupJob"];
            /**
             * Note
             * @default
             */
            note: string;
            /**
             * Report Id
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            report_id: string;
        };
        /** BackupJob */
        BackupJob: {
            /**
             * Encrypted
             * @default true
             * @constant
             */
            encrypted: true;
            /**
             * Finished At
             * @default null
             */
            finished_at: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            kind: components["schemas"]["BackupKind"];
            /**
             * Sha256
             * @default null
             */
            sha256: string | null;
            /**
             * Size Bytes
             * @default null
             */
            size_bytes: number | null;
            /**
             * Started At
             * Format: date-time
             */
            started_at: string;
            /**
             * Status
             * @enum {string}
             */
            status: "running" | "succeeded" | "failed";
            /**
             * Target
             * @description External object-storage location label, never on Server 2
             */
            target: string;
        };
        /**
         * BackupKind
         * @enum {string}
         */
        BackupKind: "logical_dump" | "wal_archive";
        /** BackupRunList */
        BackupRunList: {
            /** Items */
            items: components["schemas"]["BackupRunView"][];
        };
        /** BackupRunView */
        BackupRunView: {
            /** Encrypted */
            encrypted: boolean;
            /**
             * Finished At
             * @default null
             */
            finished_at: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "logical_dump" | "wal_archive";
            /**
             * Last Drill At
             * @default null
             */
            last_drill_at: string | null;
            /**
             * Last Drill Status
             * @default null
             */
            last_drill_status: ("succeeded" | "failed") | null;
            /**
             * Note
             * @default
             */
            note: string;
            /**
             * Sha256
             * @default null
             */
            sha256: string | null;
            /**
             * Size Bytes
             * @default null
             */
            size_bytes: number | null;
            /**
             * Started At
             * Format: date-time
             */
            started_at: string;
            /**
             * Status
             * @enum {string}
             */
            status: "running" | "succeeded" | "failed";
            /** Target */
            target: string;
        };
        /** BehaviouralInsightSummaryRequest */
        BehaviouralInsightSummaryRequest: {
            entity: components["schemas"]["ResourceRef"];
            /**
             * Window End
             * Format: date-time
             */
            window_end: string;
            /**
             * Window Start
             * Format: date-time
             */
            window_start: string;
        };
        /**
         * BehaviouralSignal
         * @description A deviation from the organisation's own baseline (behavioural analytics, BUILD LATER).
         */
        BehaviouralSignal: {
            /** Baseline */
            baseline: number;
            entity: components["schemas"]["ResourceRef"];
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Metric */
            metric: string;
            /** Model Version */
            model_version: string;
            /** Observed */
            observed: number;
            /**
             * Window End
             * Format: date-time
             */
            window_end: string;
            /**
             * Window Start
             * Format: date-time
             */
            window_start: string;
        };
        /** BillingOverview */
        BillingOverview: {
            /** Note */
            note: string;
            /** Organizations */
            organizations: components["schemas"]["OrgBillingRow"][];
            /**
             * Payment Provider
             * @default not_configured
             * @constant
             */
            payment_provider: "not_configured";
            /** Plans */
            plans: components["schemas"]["BillingPlanView"][];
        };
        /** BillingPlanCreate */
        BillingPlanCreate: {
            /**
             * Billing Interval
             * @default monthly
             * @enum {string}
             */
            billing_interval: "monthly" | "annual";
            /** Code */
            code: string;
            /**
             * Currency
             * @default NGN
             */
            currency: string;
            /**
             * Description
             * @default
             */
            description: string;
            /**
             * Features
             * @default []
             */
            features: string[];
            /**
             * Max Assets
             * @default null
             */
            max_assets: number | null;
            /**
             * Max Users
             * @default null
             */
            max_users: number | null;
            /** Name */
            name: string;
            /**
             * Price Minor
             * @description Price in the currency's minor unit (kobo, cents)
             */
            price_minor: number;
        };
        /** BillingPlanUpdate */
        BillingPlanUpdate: {
            /** Active */
            active: boolean;
        };
        /** BillingPlanView */
        BillingPlanView: {
            /** Active */
            active: boolean;
            /**
             * Billing Interval
             * @default monthly
             * @enum {string}
             */
            billing_interval: "monthly" | "annual";
            /** Code */
            code: string;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Currency
             * @default NGN
             */
            currency: string;
            /**
             * Description
             * @default
             */
            description: string;
            /**
             * Features
             * @default []
             */
            features: string[];
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Max Assets
             * @default null
             */
            max_assets: number | null;
            /**
             * Max Users
             * @default null
             */
            max_users: number | null;
            /** Name */
            name: string;
            /**
             * Price Minor
             * @description Price in the currency's minor unit (kobo, cents)
             */
            price_minor: number;
        };
        /** BrandAnalytics */
        BrandAnalytics: {
            /**
             * Bucket
             * @enum {string}
             */
            bucket: "day" | "week";
            /** By Severity */
            by_severity: {
                [key: string]: number;
            };
            /** By Source */
            by_source: {
                [key: string]: number;
            };
            /** By Status */
            by_status: {
                [key: string]: number;
            };
            /** Days */
            days: number;
            /** Findings */
            findings: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Monitoring Runs By Outcome */
            monitoring_runs_by_outcome: {
                [key: string]: number;
            };
            /**
             * Notes
             * @default []
             */
            notes: string[];
            /** Trend */
            trend: components["schemas"]["TrendBucket"][];
            /** Watch Subjects Active */
            watch_subjects_active: number;
        };
        /** BrandAuditReport */
        BrandAuditReport: {
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Limitations */
            limitations: string[];
            /** Resolver */
            resolver: string;
            /** Subjects */
            subjects: components["schemas"]["BrandAuditSubject"][];
        };
        /** BrandAuditSubject */
        BrandAuditSubject: {
            /** By Severity */
            by_severity: {
                [key: string]: number;
            };
            /** By Source */
            by_source: {
                [key: string]: number;
            };
            /**
             * Confirmed Impersonation
             * @default 0
             */
            confirmed_impersonation: number;
            /** Findings Total */
            findings_total: number;
            /**
             * Last Outcome
             * @default null
             */
            last_outcome: string | null;
            /**
             * Last Run At
             * @default null
             */
            last_run_at: string | null;
            /**
             * Leads
             * @default 0
             */
            leads: number;
            /** Open Findings */
            open_findings: number;
            /**
             * Owner Label
             * @default
             */
            owner_label: string;
            /**
             * Status
             * @default active
             */
            status: string;
            /**
             * Subject Id
             * Format: uuid
             */
            subject_id: string;
            /** Value */
            value: string;
        };
        /** BrandFinding */
        BrandFinding: {
            /**
             * Classification
             * @default lead
             * @enum {string}
             */
            classification: "lead" | "confirmed_impersonation" | "not_impersonation";
            /**
             * Classification Note
             * @default
             */
            classification_note: string;
            /**
             * Classified At
             * @default null
             */
            classified_at: string | null;
            /**
             * First Observed At
             * @default null
             */
            first_observed_at: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Observed At
             * Format: date-time
             */
            observed_at: string;
            severity: components["schemas"]["Severity"];
            /**
             * Source
             * @description e.g. crtsh, rdap, app_store, code_search, leak_site
             */
            source: string;
            /**
             * Status
             * @enum {string}
             */
            status: "new" | "triaged" | "actioned" | "dismissed";
            /**
             * Subject Id
             * Format: uuid
             */
            subject_id: string;
            /** Summary */
            summary: string;
            /**
             * Url
             * @default null
             */
            url: string | null;
        };
        /**
         * BrandFindingClassify
         * @description A similar name is a lead. Confirming impersonation needs the evidence the analyst relied on.
         */
        BrandFindingClassify: {
            /**
             * Classification
             * @enum {string}
             */
            classification: "confirmed_impersonation" | "not_impersonation";
            /** Note */
            note: string;
        };
        /** BrandFindingList */
        BrandFindingList: {
            /** Items */
            items: components["schemas"]["BrandFindingView"][];
        };
        /** BrandFindingTriage */
        BrandFindingTriage: {
            /**
             * Note
             * @default
             */
            note: string;
            /**
             * Status
             * @enum {string}
             */
            status: "triaged" | "actioned" | "dismissed";
        };
        /** BrandFindingView */
        BrandFindingView: {
            /**
             * Classification
             * @default lead
             * @enum {string}
             */
            classification: "lead" | "confirmed_impersonation" | "not_impersonation";
            /**
             * Classification Note
             * @default
             */
            classification_note: string;
            /**
             * Classified At
             * @default null
             */
            classified_at: string | null;
            /**
             * Evidence
             * @default {}
             */
            evidence: {
                [key: string]: unknown;
            };
            /**
             * First Observed At
             * @default null
             */
            first_observed_at: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Observed At
             * Format: date-time
             */
            observed_at: string;
            severity: components["schemas"]["Severity"];
            /**
             * Source
             * @description e.g. crtsh, rdap, app_store, code_search, leak_site
             */
            source: string;
            /**
             * Status
             * @enum {string}
             */
            status: "new" | "triaged" | "actioned" | "dismissed";
            /**
             * Subject Id
             * Format: uuid
             */
            subject_id: string;
            /** Summary */
            summary: string;
            /**
             * Url
             * @default null
             */
            url: string | null;
            /** Value */
            value: string;
        };
        /**
         * Capability
         * @enum {string}
         */
        Capability: "syslog_receive" | "windows_event_forward" | "file_tail" | "network_discovery" | "scan_relay" | "wazuh_agent_bridge";
        /** CaseAnalytics */
        CaseAnalytics: {
            /**
             * Bucket
             * @enum {string}
             */
            bucket: "day" | "week";
            /** By Severity */
            by_severity: {
                [key: string]: number;
            };
            /** By Status */
            by_status: {
                [key: string]: number;
            };
            /** Closed */
            closed: number;
            /** Days */
            days: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /**
             * Median Resolution Minutes
             * @description Median of closed_at - created_at over cases closed in the window
             * @default null
             */
            median_resolution_minutes: number | null;
            /**
             * Notes
             * @default []
             */
            notes: string[];
            /** Open Age Buckets */
            open_age_buckets: {
                [key: string]: number;
            };
            /** Open Now */
            open_now: number;
            /** Opened */
            opened: number;
            /** Previous Opened */
            previous_opened: number;
            /** Trend */
            trend: components["schemas"]["TrendBucket"][];
        };
        /**
         * CaseAssetCorrelation
         * @description One canonical asset of a case: the case's alerts on it and the asset's open vulnerability findings.
         */
        CaseAssetCorrelation: {
            /** Alert Ids */
            alert_ids: string[];
            /**
             * Asset Id
             * Format: uuid
             */
            asset_id: string;
            /** Criticality */
            criticality: string;
            /** Display Name */
            display_name: string;
            /** Exposure */
            exposure: string;
            /**
             * Open Findings
             * @default []
             */
            open_findings: components["schemas"]["AssetFindingRef"][];
            /**
             * Open Findings Total
             * @description All open findings of the asset; `open_findings` lists the riskiest
             * @default 0
             */
            open_findings_total: number;
        };
        /**
         * CaseAssistanceRequest
         * @description Investigation assistance for one case: its linked alerts (authoritative severities), notes, timeline and the
         *     Threat Insights matches of those alerts. A draft for the analyst; it never changes the case.
         */
        CaseAssistanceRequest: {
            /**
             * Case Id
             * Format: uuid
             */
            case_id: string;
        };
        /**
         * CaseCorrelation
         * @description SIEM and VMS evidence of one case joined through the canonical asset inventory (never by hostname guessing).
         */
        CaseCorrelation: {
            /**
             * Alerts Without Asset
             * @description Linked alerts not yet attributed to an inventory asset
             */
            alerts_without_asset: number;
            /** Assets */
            assets: components["schemas"]["CaseAssetCorrelation"][];
            /**
             * Case Id
             * Format: uuid
             */
            case_id: string;
            /**
             * Findings Visible
             * @description False when the caller may not read VMS findings (vms:read): assets and alerts are still listed, findings are not
             */
            findings_visible: boolean;
        };
        /** CaseDetail */
        CaseDetail: {
            /** Alert Count */
            alert_count: number;
            /** Alerts */
            alerts: components["schemas"]["StoredAlert"][];
            /**
             * Assignee Id
             * @default null
             */
            assignee_id: string | null;
            /**
             * Assignee Label
             * @default null
             */
            assignee_label: string | null;
            /**
             * Closed At
             * @default null
             */
            closed_at: string | null;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * First Response At
             * @default null
             */
            first_response_at: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Reference
             * @description Human reference, e.g. CASE-000042
             */
            reference: string;
            /**
             * Resolved At
             * @default null
             */
            resolved_at: string | null;
            severity: components["schemas"]["Severity"];
            /**
             * Sla Resolution Due At
             * @default null
             */
            sla_resolution_due_at: string | null;
            /**
             * Sla Response Due At
             * @description Consolidation: from the SLA policy when the case was created
             * @default null
             */
            sla_response_due_at: string | null;
            /**
             * Sla State
             * @default no_policy
             * @enum {string}
             */
            sla_state: "met" | "on_track" | "at_risk" | "breached" | "no_policy";
            /** Source */
            source: string;
            /**
             * Status
             * @enum {string}
             */
            status: "open" | "in_progress" | "resolved" | "closed";
            /** Timeline */
            timeline: components["schemas"]["CaseEvent"][];
            /** Title */
            title: string;
            /**
             * Updated At
             * Format: date-time
             */
            updated_at: string;
        };
        /** CaseEvent */
        CaseEvent: {
            /** Actor Label */
            actor_label: string;
            /** Body */
            body: string;
            /** Id */
            id: number;
            /**
             * Kind
             * @enum {string}
             */
            kind: "created" | "note" | "status_changed" | "alert_linked" | "assigned" | "remediation" | "evidence" | "sla_escalated" | "closure" | "severity_changed";
            /**
             * Occurred At
             * Format: date-time
             */
            occurred_at: string;
        };
        /** CaseList */
        CaseList: {
            /** Items */
            items: components["schemas"]["CaseSummary"][];
            /** Limit */
            limit: number;
            /** Offset */
            offset: number;
            /** Total */
            total: number;
        };
        /**
         * CaseNoteAcceptance
         * @description An analyst turns a draft into a real case note (possibly edited). Only this writes to the case.
         */
        CaseNoteAcceptance: {
            /** Final Body Markdown */
            final_body_markdown: string;
            /**
             * Result Id
             * Format: uuid
             */
            result_id: string;
            review: components["schemas"]["HumanReview"];
        };
        /** CaseNoteCreate */
        CaseNoteCreate: {
            /** Body */
            body: string;
            /**
             * Kind
             * @description Consolidation: remediation and evidence notes are typed timeline entries
             * @default note
             * @enum {string}
             */
            kind: "note" | "remediation" | "evidence";
        };
        /** CaseNoteDraft */
        CaseNoteDraft: {
            /** Body Markdown */
            body_markdown: string;
            /**
             * Case Id
             * Format: uuid
             */
            case_id: string;
            /** Citations */
            citations: components["schemas"]["Citation"][];
            /**
             * Note Kind
             * @enum {string}
             */
            note_kind: "progress" | "handover" | "closure";
            /**
             * Result Id
             * Format: uuid
             */
            result_id: string;
        };
        /** CaseNoteDraftRequest */
        CaseNoteDraftRequest: {
            /**
             * Case Id
             * Format: uuid
             */
            case_id: string;
            /**
             * Evidence Ids
             * @description Optional: limit the bundle to these case evidence items
             * @default []
             */
            evidence_ids: string[];
            /**
             * Note Kind
             * @enum {string}
             */
            note_kind: "progress" | "handover" | "closure";
        };
        /** CasePromotionResult */
        CasePromotionResult: {
            /**
             * Case Id
             * Format: uuid
             */
            case_id: string;
            /**
             * Created
             * @description False when an existing case with the same dedupe key was returned
             */
            created: boolean;
            /** Linked Alert Ids */
            linked_alert_ids: string[];
        };
        /** CaseSlaView */
        CaseSlaView: {
            /**
             * Assignee Label
             * @default null
             */
            assignee_label: string | null;
            /**
             * Case Id
             * Format: uuid
             */
            case_id: string;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Escalated At
             * @default null
             */
            escalated_at: string | null;
            /**
             * First Response At
             * @default null
             */
            first_response_at: string | null;
            /** Reference */
            reference: string;
            /**
             * Resolution Due At
             * @default null
             */
            resolution_due_at: string | null;
            /**
             * Resolution State
             * @enum {string}
             */
            resolution_state: "met" | "on_track" | "at_risk" | "breached" | "no_policy";
            /**
             * Resolved At
             * @default null
             */
            resolved_at: string | null;
            /**
             * Response Due At
             * @default null
             */
            response_due_at: string | null;
            /**
             * Response State
             * @enum {string}
             */
            response_state: "met" | "on_track" | "at_risk" | "breached" | "no_policy";
            /**
             * Severity
             * @enum {string}
             */
            severity: "critical" | "high" | "medium" | "low";
            /** Status */
            status: string;
            /** Title */
            title: string;
        };
        /** CaseStatusUpdate */
        CaseStatusUpdate: {
            /**
             * Note
             * @default
             */
            note: string;
            /**
             * Status
             * @enum {string}
             */
            status: "open" | "in_progress" | "resolved" | "closed";
        };
        /** CaseSummary */
        CaseSummary: {
            /** Alert Count */
            alert_count: number;
            /**
             * Assignee Id
             * @default null
             */
            assignee_id: string | null;
            /**
             * Assignee Label
             * @default null
             */
            assignee_label: string | null;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * First Response At
             * @default null
             */
            first_response_at: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Reference
             * @description Human reference, e.g. CASE-000042
             */
            reference: string;
            /**
             * Resolved At
             * @default null
             */
            resolved_at: string | null;
            severity: components["schemas"]["Severity"];
            /**
             * Sla Resolution Due At
             * @default null
             */
            sla_resolution_due_at: string | null;
            /**
             * Sla Response Due At
             * @description Consolidation: from the SLA policy when the case was created
             * @default null
             */
            sla_response_due_at: string | null;
            /**
             * Sla State
             * @default no_policy
             * @enum {string}
             */
            sla_state: "met" | "on_track" | "at_risk" | "breached" | "no_policy";
            /** Source */
            source: string;
            /**
             * Status
             * @enum {string}
             */
            status: "open" | "in_progress" | "resolved" | "closed";
            /** Title */
            title: string;
            /**
             * Updated At
             * Format: date-time
             */
            updated_at: string;
        };
        /** ChangeItem */
        ChangeItem: {
            /**
             * At
             * Format: date-time
             */
            at: string;
            /** Changed Fields */
            changed_fields: string[];
            /** Entity Id */
            entity_id: string;
            /** Entity Type */
            entity_type: string;
            /** Id */
            id: number;
            /**
             * Kind
             * @enum {string}
             */
            kind: "new" | "modified" | "rejected";
            /** Source */
            source: string;
        };
        /** ChangeList */
        ChangeList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["ChangeItem"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /** ChannelList */
        ChannelList: {
            /** Items */
            items: components["schemas"]["ChannelState"][];
        };
        /** ChannelState */
        ChannelState: {
            /** Available */
            available: boolean;
            /**
             * Channel
             * @enum {string}
             */
            channel: "email" | "in_app";
            /**
             * Detail
             * @default
             */
            detail: string;
        };
        /** ChatCitation */
        ChatCitation: {
            /** Citation Id */
            citation_id: string;
            /** Excerpt */
            excerpt: string;
            /**
             * Href
             * @default
             */
            href: string;
            /** Label */
            label: string;
            ref: components["schemas"]["ResourceRef"];
        };
        /** ChatConversationCreate */
        ChatConversationCreate: {
            /**
             * Title
             * @default New conversation
             */
            title: string;
        };
        /** ChatConversationList */
        ChatConversationList: {
            /** Items */
            items: components["schemas"]["ChatConversationView"][];
        };
        /** ChatConversationView */
        ChatConversationView: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Messages
             * @default []
             */
            messages: components["schemas"]["ChatMessageView"][];
            /** Title */
            title: string;
            /**
             * Updated At
             * Format: date-time
             */
            updated_at: string;
        };
        /** ChatExchange */
        ChatExchange: {
            answer: components["schemas"]["ChatMessageView"];
            question: components["schemas"]["ChatMessageView"];
        };
        /** ChatMessageCreate */
        ChatMessageCreate: {
            /** Content */
            content: string;
        };
        /** ChatMessageView */
        ChatMessageView: {
            /**
             * Citations
             * @default []
             */
            citations: components["schemas"]["ChatCitation"][];
            /** Content */
            content: string;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * @description The AI-drafted answer job, when NHAAI is configured
             * @default null
             */
            nhai: components["schemas"]["NhaiJob"] | null;
            /**
             * Role
             * @enum {string}
             */
            role: "user" | "assistant";
            /**
             * State
             * @enum {string}
             */
            state: "complete" | "refused";
            /**
             * Tools
             * @default []
             */
            tools: components["schemas"]["ChatToolCall"][];
        };
        /** ChatToolCall */
        ChatToolCall: {
            /**
             * Detail
             * @default
             */
            detail: string;
            /** Permission */
            permission: string;
            /**
             * Records
             * @default 0
             */
            records: number;
            /**
             * State
             * @enum {string}
             */
            state: "ok" | "empty" | "not_permitted" | "unavailable";
            /** Tool */
            tool: string;
        };
        /** ChatTurn */
        ChatTurn: {
            /** Content */
            content: string;
            /**
             * Role
             * @enum {string}
             */
            role: "system" | "user" | "assistant";
        };
        /** CidrCreate */
        CidrCreate: {
            /**
             * Cidr
             * @description IPv4 range in CIDR notation, e.g. 192.168.10.0/24
             */
            cidr: string;
            /**
             * Note
             * @default
             */
            note: string;
        };
        /** CidrView */
        CidrView: {
            /** Cidr */
            cidr: string;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Decided At
             * @default null
             */
            decided_at: string | null;
            /**
             * Decided Label
             * @default
             */
            decided_label: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Note
             * @default
             */
            note: string;
            /**
             * Routed
             * @description True when the access path for this approved range exists in the private network service
             * @default false
             */
            routed: boolean;
            /**
             * Status
             * @enum {string}
             */
            status: "pending" | "approved" | "rejected";
        };
        /** Citation */
        Citation: {
            /**
             * Citation Id
             * @description Evidence key within one bundle
             */
            citation_id: string;
            /** Excerpt */
            excerpt: string;
            ref: components["schemas"]["ResourceRef"];
        };
        /** ClientIncident */
        ClientIncident: {
            /** Alerts */
            alerts: number;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Number */
            number: number;
            /**
             * Opened At
             * Format: date-time
             */
            opened_at: string;
            /** Severity */
            severity: string;
            /**
             * Sla Resolution Due At
             * @default null
             */
            sla_resolution_due_at: string | null;
            /** Status */
            status: string;
            /** Title */
            title: string;
            /**
             * Updated At
             * Format: date-time
             */
            updated_at: string;
        };
        /** ClientOverview */
        ClientOverview: {
            /** Alerts 30D */
            alerts_30d: number;
            /** Alerts Previous 30D */
            alerts_previous_30d: number;
            /** Endpoints */
            endpoints: number;
            /** Endpoints Active */
            endpoints_active: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Incidents */
            incidents: components["schemas"]["ClientIncident"][];
            /** Integrations */
            integrations: components["schemas"]["IntegrationItem"][];
            /** Notifications Unread */
            notifications_unread: number;
            /** Open Incidents */
            open_incidents: number;
            /** Organization */
            organization: string;
            /** Reports Available */
            reports_available: number;
            /** Resolved Incidents 30D */
            resolved_incidents_30d: number;
            /** Vulnerabilities Open */
            vulnerabilities_open: {
                [key: string]: number;
            };
        };
        /** CniiAccessResponse */
        CniiAccessResponse: {
            /**
             * Active Org Id
             * Format: uuid
             */
            active_org_id: string;
            /**
             * Designation Id
             * Format: uuid
             */
            designation_id: string;
            /**
             * Note
             * @default Access check only. CNII data endpoints are not built in Phase 2.
             */
            note: string;
            /** Sector */
            sector: string;
        };
        /** CniiAnalytics */
        CniiAnalytics: {
            /** Assets By Sector */
            assets_by_sector: {
                [key: string]: number;
            };
            /**
             * Availability Percent
             * @description up divided by up, degraded and down checks; not_run checks are excluded. Absent when no check ran.
             * @default null
             */
            availability_percent: number | null;
            /**
             * Bucket
             * @enum {string}
             */
            bucket: "day" | "week";
            /** By Outcome */
            by_outcome: {
                [key: string]: number;
            };
            /** Checks */
            checks: number;
            /** Days */
            days: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /**
             * Median Latency Ms
             * @default null
             */
            median_latency_ms: number | null;
            /** Monitored Assets */
            monitored_assets: number;
            /**
             * Notes
             * @default []
             */
            notes: string[];
            /** Trend */
            trend: components["schemas"]["TrendBucket"][];
        };
        /**
         * CniiAuthorizationCreate
         * @description The record that authorizes monitoring of designated CNII assets. Without an active one, nothing is monitored.
         */
        CniiAuthorizationCreate: {
            /**
             * Document Sha256
             * @default null
             */
            document_sha256: string | null;
            /** Issuing Authority */
            issuing_authority: string;
            /** Reference */
            reference: string;
            /** Scope Description */
            scope_description: string;
            /** Sectors */
            sectors: ("power" | "water" | "ict" | "finance" | "health" | "publicadmin" | "education" | "defence" | "transport" | "food" | "safety" | "industrial" | "mines")[];
            /**
             * Valid From
             * Format: date-time
             */
            valid_from: string;
            /**
             * Valid Until
             * Format: date-time
             */
            valid_until: string;
        };
        /** CniiAuthorizationList */
        CniiAuthorizationList: {
            /** Items */
            items: components["schemas"]["CniiAuthorizationView"][];
        };
        /** CniiAuthorizationRevoke */
        CniiAuthorizationRevoke: {
            /** Reason */
            reason: string;
        };
        /** CniiAuthorizationView */
        CniiAuthorizationView: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Document Sha256
             * @default null
             */
            document_sha256: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Issuing Authority */
            issuing_authority: string;
            /**
             * Monitored Assets
             * @default 0
             */
            monitored_assets: number;
            /** Recorded By */
            recorded_by: string;
            /** Reference */
            reference: string;
            /**
             * Revoked At
             * @default null
             */
            revoked_at: string | null;
            /**
             * Revoked Reason
             * @default null
             */
            revoked_reason: string | null;
            /** Scope Description */
            scope_description: string;
            /** Sectors */
            sectors: ("power" | "water" | "ict" | "finance" | "health" | "publicadmin" | "education" | "defence" | "transport" | "food" | "safety" | "industrial" | "mines")[];
            /**
             * State
             * @enum {string}
             */
            state: "active" | "not_yet_valid" | "expired" | "revoked";
            /**
             * Valid From
             * Format: date-time
             */
            valid_from: string;
            /**
             * Valid Until
             * Format: date-time
             */
            valid_until: string;
        };
        /** CniiCheckView */
        CniiCheckView: {
            /** Detail */
            detail: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "availability" | "vulnerability_scan";
            /**
             * Latency Ms
             * @default null
             */
            latency_ms: number | null;
            /**
             * Observed At
             * Format: date-time
             */
            observed_at: string;
            /**
             * Outcome
             * @enum {string}
             */
            outcome: "up" | "down" | "degraded" | "not_run";
            /** Source */
            source: string;
        };
        /** CniiDesignation */
        CniiDesignation: {
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /**
             * Granted At
             * Format: date-time
             */
            granted_at: string;
            /**
             * Granted By
             * Format: uuid
             */
            granted_by: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Revoked At
             * @default null
             */
            revoked_at: string | null;
            /** Scope Org Ids */
            scope_org_ids: string[] | null;
            /** Sectors */
            sectors: ("power" | "water" | "ict" | "finance" | "health" | "publicadmin" | "education" | "defence" | "transport" | "food" | "safety" | "industrial" | "mines")[];
            /**
             * User Id
             * Format: uuid
             */
            user_id: string;
        };
        /**
         * CniiDesignationGrant
         * @description Granted by a super_admin (platform). Audited. Always expires.
         */
        CniiDesignationGrant: {
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /** Reason */
            reason: string;
            /**
             * Scope Org Ids
             * @description None = every organisation in those sectors
             * @default null
             */
            scope_org_ids: string[] | null;
            /** Sectors */
            sectors: ("power" | "water" | "ict" | "finance" | "health" | "publicadmin" | "education" | "defence" | "transport" | "food" | "safety" | "industrial" | "mines")[];
            /**
             * User Id
             * Format: uuid
             */
            user_id: string;
        };
        /** CniiDesignationList */
        CniiDesignationList: {
            /** Items */
            items: components["schemas"]["CniiDesignation"][];
        };
        /** CniiDesignationRevoke */
        CniiDesignationRevoke: {
            /**
             * Designation Id
             * Format: uuid
             */
            designation_id: string;
            /** Reason */
            reason: string;
        };
        /** CniiMonitoredAssetCreate */
        CniiMonitoredAssetCreate: {
            /**
             * Asset Id
             * Format: uuid
             */
            asset_id: string;
            /**
             * Authorization Id
             * Format: uuid
             */
            authorization_id: string;
            /**
             * Monitoring
             * @default both
             * @enum {string}
             */
            monitoring: "availability" | "vulnerability" | "both";
            /** Owning Unit */
            owning_unit: string;
            /**
             * Sector
             * @enum {string}
             */
            sector: "power" | "water" | "ict" | "finance" | "health" | "publicadmin" | "education" | "defence" | "transport" | "food" | "safety" | "industrial" | "mines";
        };
        /** CniiMonitoredAssetList */
        CniiMonitoredAssetList: {
            /** Items */
            items: components["schemas"]["CniiMonitoredAssetView"][];
        };
        /** CniiMonitoredAssetStatus */
        CniiMonitoredAssetStatus: {
            /** Reason */
            reason: string;
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "suspended";
        };
        /** CniiMonitoredAssetView */
        CniiMonitoredAssetView: {
            /**
             * Asset Id
             * Format: uuid
             */
            asset_id: string;
            /** Asset Kind */
            asset_kind: string;
            /** Asset Name */
            asset_name: string;
            /**
             * Authorization Id
             * Format: uuid
             */
            authorization_id: string;
            /** Authorization Reference */
            authorization_reference: string;
            /**
             * Authorization State
             * @enum {string}
             */
            authorization_state: "active" | "not_yet_valid" | "expired" | "revoked";
            /**
             * Availability 30D
             * @description Share of recorded availability checks that were up; None when no check was recorded
             * @default null
             */
            availability_30d: number | null;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Critical Findings */
            critical_findings: number;
            /**
             * Evidence State
             * @default none
             * @enum {string}
             */
            evidence_state: "fresh" | "stale" | "none";
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** @default null */
            last_check: components["schemas"]["CniiCheckView"] | null;
            /**
             * Last Evidence At
             * @description Last SUCCESSFUL evidence (a completed check), not the last scheduler run
             * @default null
             */
            last_evidence_at: string | null;
            /**
             * Monitoring
             * @enum {string}
             */
            monitoring: "availability" | "vulnerability" | "both";
            /** Open Findings */
            open_findings: number;
            /** Owning Unit */
            owning_unit: string;
            /**
             * Schedules
             * @default []
             */
            schedules: components["schemas"]["CniiScheduleView"][];
            /**
             * Sector
             * @enum {string}
             */
            sector: "power" | "water" | "ict" | "finance" | "health" | "publicadmin" | "education" | "defence" | "transport" | "food" | "safety" | "industrial" | "mines";
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "suspended";
        };
        /** CniiOrgProfile */
        CniiOrgProfile: {
            /**
             * Criticality
             * @enum {string}
             */
            criticality: "vital" | "high" | "moderate";
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
            /** Org Name */
            org_name: string;
            /** Sectors */
            sectors: ("power" | "water" | "ict" | "finance" | "health" | "publicadmin" | "education" | "defence" | "transport" | "food" | "safety" | "industrial" | "mines")[];
            /**
             * Updated At
             * Format: date-time
             */
            updated_at: string;
        };
        /** CniiOrgProfileList */
        CniiOrgProfileList: {
            /** Items */
            items: components["schemas"]["CniiOrgProfile"][];
        };
        /** CniiOrgProfileSet */
        CniiOrgProfileSet: {
            /**
             * Criticality
             * @enum {string}
             */
            criticality: "vital" | "high" | "moderate";
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
            /** Sectors */
            sectors: ("power" | "water" | "ict" | "finance" | "health" | "publicadmin" | "education" | "defence" | "transport" | "food" | "safety" | "industrial" | "mines")[];
        };
        /** CniiOverview */
        CniiOverview: {
            /**
             * Assets With Fresh Evidence
             * @description Active designated assets with a completed check in the last 24 hours
             * @default 0
             */
            assets_with_fresh_evidence: number;
            /**
             * Assets Without Evidence
             * @description Active designated assets that have never produced a completed check
             * @default 0
             */
            assets_without_evidence: number;
            /** Authorizations Active */
            authorizations_active: number;
            /** Authorizations Expiring 30D */
            authorizations_expiring_30d: number;
            /** Availability Checks 30D */
            availability_checks_30d: number;
            /** By Sector */
            by_sector: {
                [key: string]: number;
            };
            /** Critical Findings */
            critical_findings: number;
            /** Designation Sectors */
            designation_sectors: ("power" | "water" | "ict" | "finance" | "health" | "publicadmin" | "education" | "defence" | "transport" | "food" | "safety" | "industrial" | "mines")[];
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Monitored Assets */
            monitored_assets: number;
            /** Open Findings */
            open_findings: number;
            /**
             * Probe
             * @description Whether an availability probe is configured in this installation
             */
            probe: string;
            /** Suspended Assets */
            suspended_assets: number;
        };
        /** CniiScheduleSet */
        CniiScheduleSet: {
            /**
             * Check Kind
             * @enum {string}
             */
            check_kind: "availability" | "vulnerability_scan";
            /**
             * Enabled
             * @default false
             */
            enabled: boolean;
            /** Interval Minutes */
            interval_minutes: number;
        };
        /** CniiScheduleView */
        CniiScheduleView: {
            /**
             * Check Kind
             * @enum {string}
             */
            check_kind: "availability" | "vulnerability_scan";
            /** Enabled */
            enabled: boolean;
            /** Execution */
            execution: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Interval Minutes */
            interval_minutes: number;
            /**
             * Last Evidence At
             * @description Time of the last check that produced an actual result (up, down or degraded). None when no check has ever completed.
             * @default null
             */
            last_evidence_at: string | null;
            /**
             * Last Run At
             * @description When the scheduler last RECORDED a due check. Scheduler activity only; it is never evidence that anything was assessed.
             * @default null
             */
            last_run_at: string | null;
            /**
             * Next Due At
             * @default null
             */
            next_due_at: string | null;
            /**
             * State
             * @default not_scheduled
             * @enum {string}
             */
            state: "not_scheduled" | "scheduled" | "attempted" | "running" | "completed" | "failed" | "not_run" | "stale" | "unavailable";
            /**
             * State Reason
             * @default
             */
            state_reason: string;
        };
        /** CniiSectorOverview */
        CniiSectorOverview: {
            /**
             * Designation Expires At
             * Format: date-time
             */
            designation_expires_at: string;
            /**
             * Designation Id
             * Format: uuid
             */
            designation_id: string;
            /** Items */
            items: components["schemas"]["CniiSectorRow"][];
            /**
             * Sector
             * @enum {string}
             */
            sector: "power" | "water" | "ict" | "finance" | "health" | "publicadmin" | "education" | "defence" | "transport" | "food" | "safety" | "industrial" | "mines";
        };
        /** CniiSectorRow */
        CniiSectorRow: {
            /** Critical Alerts 7D */
            critical_alerts_7d: number;
            /**
             * Criticality
             * @enum {string}
             */
            criticality: "vital" | "high" | "moderate";
            /** Open Alerts */
            open_alerts: number;
            /** Open Cases */
            open_cases: number;
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
            /** Org Name */
            org_name: string;
        };
        /** CollectorConfig */
        CollectorConfig: {
            /** Config Version */
            config_version: number;
            /**
             * Issued At
             * Format: date-time
             */
            issued_at: string;
            /**
             * Signature
             * @description Detached signature over the canonical JSON of this document (algorithm per ADR)
             */
            signature: string;
            /** Sources */
            sources: components["schemas"]["SourceDefinition"][];
            /**
             * Telemetry Max Batch
             * @default 500
             */
            telemetry_max_batch: number;
            /**
             * Telemetry Max Rate Per Minute
             * @default 60000
             */
            telemetry_max_rate_per_minute: number;
        };
        /**
         * CollectorHealth
         * @enum {string}
         */
        CollectorHealth: "ok" | "degraded" | "failing";
        /** CollectorHeartbeat */
        CollectorHeartbeat: {
            /** Collector Version */
            collector_version: string;
            /** Config Version */
            config_version: number;
            /**
             * Dropped Since Last
             * @default 0
             */
            dropped_since_last: number;
            health: components["schemas"]["CollectorHealth"];
            /**
             * Problems
             * @default []
             */
            problems: string[];
            /** Queue Depth */
            queue_depth: number;
            /**
             * Sent At
             * Format: date-time
             */
            sent_at: string;
            /**
             * Sources Active
             * @default 0
             */
            sources_active: number;
        };
        /**
         * CollectorRecord
         * @description Stored view of a collector (internal; org_id is the identity's, never client-supplied).
         */
        CollectorRecord: {
            /** Capabilities */
            capabilities: components["schemas"]["Capability"][];
            /**
             * Identity Id
             * Format: uuid
             */
            identity_id: string;
            /**
             * Last Heartbeat At
             * @default null
             */
            last_heartbeat_at: string | null;
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
            /**
             * Site Id
             * Format: uuid
             */
            site_id: string;
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "revoked";
        };
        /** CommandList */
        CommandList: {
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Items */
            items: components["schemas"]["CommandRecord"][];
            /**
             * Per Organization
             * @description Records returned per organization slug (before the overall limit)
             */
            per_organization: {
                [key: string]: number;
            };
            /**
             * Truncated
             * @description True when an organization had more matching records than were read
             */
            truncated: boolean;
            /**
             * View
             * @enum {string}
             */
            view: "assets" | "alerts" | "vulnerabilities" | "scans" | "cases" | "intel" | "nhai" | "soar_runs" | "soar_approvals" | "reports";
        };
        /** CommandOrg */
        CommandOrg: {
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "platform" | "client";
            /** Name */
            name: string;
            /** Slug */
            slug: string;
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "suspended" | "archived";
        };
        /** CommandOverview */
        CommandOverview: {
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Organizations */
            organizations: components["schemas"]["OrgPosture"][];
            /**
             * Scope
             * @enum {string}
             */
            scope: "platform" | "assigned";
            /** Totals */
            totals: {
                [key: string]: number;
            };
        };
        /**
         * CommandRecord
         * @description One tenant-owned record, labelled with its owner. `fields` holds the view's columns (documented per view).
         */
        CommandRecord: {
            /**
             * At
             * @default null
             */
            at: string | null;
            /**
             * Fields
             * @default {}
             */
            fields: {
                [key: string]: unknown;
            };
            /** Id */
            id: string;
            org: components["schemas"]["CommandOrg"];
            /**
             * Severity
             * @default null
             */
            severity: string | null;
            /**
             * Status
             * @default null
             */
            status: string | null;
            /** Title */
            title: string;
        };
        /** CommandScope */
        CommandScope: {
            /** Can Export */
            can_export: boolean;
            /** Organizations */
            organizations: components["schemas"]["CommandOrg"][];
            /**
             * Scope
             * @description platform: every organization; assigned: home + operations assignments
             * @enum {string}
             */
            scope: "platform" | "assigned";
            /**
             * Views
             * @description The views this person's permissions allow
             */
            views: ("assets" | "alerts" | "vulnerabilities" | "scans" | "cases" | "intel" | "nhai" | "soar_runs" | "soar_approvals" | "reports")[];
        };
        /** CompliancePolicyRow */
        CompliancePolicyRow: {
            /**
             * Average Score
             * @default null
             */
            average_score: number | null;
            /** Endpoints */
            endpoints: number;
            /** Failed Checks */
            failed_checks: number;
            /** Name */
            name: string;
            /** Passed Checks */
            passed_checks: number;
            /** Policy Id */
            policy_id: string;
        };
        /** ComplianceView */
        ComplianceView: {
            /**
             * Endpoints Assessed
             * @default 0
             */
            endpoints_assessed: number;
            /**
             * Note
             * @default
             */
            note: string;
            /**
             * Policies
             * @default []
             */
            policies: components["schemas"]["CompliancePolicyRow"][];
            source: components["schemas"]["ConnectorState"];
        };
        /** ComponentHealth */
        ComponentHealth: {
            /**
             * Checked At
             * @default null
             */
            checked_at: string | null;
            /** Detail */
            detail: string;
            /** Key */
            key: string;
            /** Label */
            label: string;
            /**
             * State
             * @enum {string}
             */
            state: "ok" | "degraded" | "failing" | "unconfigured" | "unknown";
        };
        /**
         * ComponentHeartbeat
         * @description Sent by a background component every <= 60 s. Identity (and organisation, for tenant-bound
         *     components) comes from the authenticated machine credential.
         */
        ComponentHeartbeat: {
            /** Component Version */
            component_version: string;
            /**
             * Dependencies
             * @default []
             */
            dependencies: components["schemas"]["DependencyCheck"][];
            /**
             * In Flight
             * @default 0
             */
            in_flight: number;
            /**
             * Queue Depth
             * @default 0
             */
            queue_depth: number;
            /**
             * Sent At
             * Format: date-time
             */
            sent_at: string;
            state: components["schemas"]["HealthState"];
        };
        /**
         * ComponentKind
         * @enum {string}
         */
        ComponentKind: "api" | "vms_worker" | "soar_worker" | "forwarder" | "collector" | "job_runner" | "backup_agent" | "ai_gateway";
        /**
         * ComponentStatus
         * @description Read model for Platform Health. `stale` when no heartbeat arrived within 3 intervals.
         */
        ComponentStatus: {
            component: components["schemas"]["ComponentKind"];
            /**
             * Dependencies
             * @default []
             */
            dependencies: components["schemas"]["DependencyCheck"][];
            /**
             * Identity Id
             * @default null
             */
            identity_id: string | null;
            /**
             * Last Heartbeat At
             * @default null
             */
            last_heartbeat_at: string | null;
            /** State */
            state: components["schemas"]["HealthState"] | ("stale" | "never_seen");
            /**
             * Version
             * @default null
             */
            version: string | null;
        };
        /** ConflictList */
        ConflictList: {
            /** Items */
            items: components["schemas"]["ConflictView"][];
        };
        /** ConflictResolve */
        ConflictResolve: {
            /**
             * Action
             * @enum {string}
             */
            action: "resolve" | "dismiss" | "reopen";
            /**
             * Note
             * @default
             */
            note: string;
        };
        /**
         * ConflictView
         * @description One identifier already bound to another asset, recorded once (not once per sync).
         */
        ConflictView: {
            /**
             * Asset Id
             * Format: uuid
             */
            asset_id: string;
            /** Asset Name */
            asset_name: string;
            /**
             * Bound To Asset Id
             * @default null
             */
            bound_to_asset_id: string | null;
            /**
             * Bound To Asset Name
             * @default null
             */
            bound_to_asset_name: string | null;
            /**
             * Conflict Class
             * @enum {string}
             */
            conflict_class: "strong" | "shared_weak";
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Identifier Kind */
            identifier_kind: string;
            /** Identifier Value */
            identifier_value: string;
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            /** Occurrences */
            occurrences: number;
            /**
             * Resolution Note
             * @default
             */
            resolution_note: string;
            /**
             * Resolved At
             * @default null
             */
            resolved_at: string | null;
            /**
             * Resolved By
             * @default
             */
            resolved_by: string;
            /** Source */
            source: string;
            /**
             * Status
             * @enum {string}
             */
            status: "open" | "resolved" | "dismissed";
        };
        /** ConnectionItem */
        ConnectionItem: {
            /**
             * Can Enable
             * @description False while the source's rights are denied
             */
            can_enable: boolean;
            /** Enabled */
            enabled: boolean;
            /** Key */
            key: string;
            /**
             * Reason
             * @default
             */
            reason: string;
            /**
             * Scope
             * @constant
             */
            scope: "global";
            /**
             * State
             * @enum {string}
             */
            state: "healthy" | "stale" | "failed" | "disabled" | "gated";
            /** Title */
            title: string;
        };
        /** ConnectionList */
        ConnectionList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["ConnectionItem"][];
        };
        /** ConnectionUpdate */
        ConnectionUpdate: {
            /** Enabled */
            enabled: boolean;
            /**
             * Reason
             * @default
             */
            reason: string;
        };
        /** ConnectorCreate */
        ConnectorCreate: {
            /** Display Name */
            display_name: string;
            /**
             * External Tenant Id
             * @description Microsoft Entra tenant id or verified domain; for Google Workspace the admin address the service account acts as
             */
            external_tenant_id: string;
            /**
             * Provider
             * @enum {string}
             */
            provider: "microsoft_graph" | "google_workspace" | "cisco_umbrella" | "cisco_duo" | "cisco_meraki" | "cisco_secure_endpoint";
        };
        /**
         * ConnectorEnrollRequest
         * @description Sent by the installer on the connector host (public; the single-use ticket is the only key).
         */
        ConnectorEnrollRequest: {
            /** Hostname */
            hostname: string;
            /** Os */
            os: string;
            /** Ticket */
            ticket: string;
            /** Version */
            version: string;
        };
        /** ConnectorEnrollResult */
        ConnectorEnrollResult: {
            /**
             * Connector Id
             * Format: uuid
             */
            connector_id: string;
            /**
             * Credential
             * @description The connector's machine credential; returned once over TLS and never stored by NovrSOC in the clear
             */
            credential: string;
            /** Heartbeat Seconds */
            heartbeat_seconds: number;
            overlay: components["schemas"]["OverlayEnrollment"];
        };
        /** ConnectorHeartbeat */
        ConnectorHeartbeat: {
            /**
             * Advertised Routes
             * @default []
             */
            advertised_routes: string[];
            /** @default null */
            lan_check: components["schemas"]["LanCheckReport"] | null;
            /**
             * Sequence
             * @description Strictly increasing; a repeated or older value is refused (replay protection)
             */
            sequence: number;
            /**
             * State
             * @enum {string}
             */
            state: "starting" | "connected" | "degraded" | "stopping";
            /** Version */
            version: string;
        };
        /** ConnectorHeartbeatResult */
        ConnectorHeartbeatResult: {
            /** Approved Routes */
            approved_routes: string[];
            /**
             * Desired State
             * @enum {string}
             */
            desired_state: "active" | "revoked";
            /**
             * @description A user-started discovery run assigned to this connector
             * @default null
             */
            discovery: components["schemas"]["DiscoveryTask"] | null;
            /**
             * Discovery Cancel
             * @description Runs this connector must stop
             * @default []
             */
            discovery_cancel: string[];
            /** Interval Seconds */
            interval_seconds: number;
            /**
             * @description The single LAN host to probe, always inside an approved range
             * @default null
             */
            verify: components["schemas"]["VerifyHost"] | null;
        };
        /**
         * ConnectorInstall
         * @description Returned once: the command contains the single-use enrollment ticket, which is never shown again.
         */
        ConnectorInstall: {
            /** Command */
            command: string;
            connector: components["schemas"]["ConnectorView"];
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /** Notes */
            notes: string[];
        };
        /**
         * ConnectorState
         * @description State of one internal connector, as established by the API. Never claims a connection it has not made.
         */
        ConnectorState: {
            /**
             * Checked At
             * @description When reachability was last checked; null = never
             * @default null
             */
            checked_at: string | null;
            /**
             * Connector
             * @enum {string}
             */
            connector: "wazuh_manager" | "wazuh_indexer" | "nvidia_nim";
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * State
             * @enum {string}
             */
            state: "unconfigured" | "local_fixture" | "connected" | "unavailable" | "error";
        };
        /** ConnectorTestResult */
        ConnectorTestResult: {
            /** Detail */
            detail: string;
            /** Ok */
            ok: boolean;
            /**
             * Status
             * @enum {string}
             */
            status: "connected" | "pending" | "error" | "disconnected" | "not_supported" | "unconfigured" | "stale";
            /**
             * Tested At
             * Format: date-time
             */
            tested_at: string;
        };
        /** ConnectorView */
        ConnectorView: {
            /**
             * Advertised Routes
             * @default []
             */
            advertised_routes: string[];
            /**
             * Enrolled At
             * @default null
             */
            enrolled_at: string | null;
            /**
             * Hostname
             * @default
             */
            hostname: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Lan Checked At
             * @default null
             */
            lan_checked_at: string | null;
            /**
             * Lan Detail
             * @default
             */
            lan_detail: string;
            /**
             * Lan State
             * @description The connector's own check that it can reach the verification host in the LAN
             * @default none
             * @enum {string}
             */
            lan_state: "none" | "passed" | "failed";
            /**
             * Last Seen At
             * @default null
             */
            last_seen_at: string | null;
            /** Name */
            name: string;
            /**
             * Network Id
             * Format: uuid
             */
            network_id: string;
            /**
             * Os
             * @default
             */
            os: string;
            /**
             * Peer Checked At
             * @default null
             */
            peer_checked_at: string | null;
            /**
             * Peer Connected
             * @description As last observed in the private network service; None until first observed
             * @default null
             */
            peer_connected: boolean | null;
            /**
             * Peer Joined
             * @description The connector's peer has joined the private network service
             * @default false
             */
            peer_joined: boolean;
            /**
             * Revoked At
             * @default null
             */
            revoked_at: string | null;
            /**
             * Routing Peer
             * @description This connector is configured as the routing peer for the network
             * @default false
             */
            routing_peer: boolean;
            /**
             * State
             * @enum {string}
             */
            state: "pending" | "online" | "offline" | "revoked";
            /**
             * Status
             * @enum {string}
             */
            status: "pending" | "enrolled" | "revoked";
            /**
             * Ticket Expires At
             * @description While not yet enrolled: when the enrollment command stops working
             * @default null
             */
            ticket_expires_at: string | null;
            /**
             * Unapproved Routes
             * @description Ranges the connector advertises that are NOT approved; they carry no traffic
             * @default []
             */
            unapproved_routes: string[];
            /**
             * Version
             * @default
             */
            version: string;
        };
        /**
         * ContextBundle
         * @description What the model sees. Never crosses organisations; sent only to the local inference backend.
         */
        ContextBundle: {
            /**
             * Assembled At
             * Format: date-time
             */
            assembled_at: string;
            /**
             * Assembled For
             * Format: uuid
             * @description The requesting user (audit)
             */
            assembled_for: string;
            /**
             * Bundle Id
             * Format: uuid
             */
            bundle_id: string;
            /** Evidence */
            evidence: components["schemas"]["EvidenceItem"][];
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
            subject: components["schemas"]["ResourceRef"];
            task: components["schemas"]["NhaiTask"];
        };
        /** ContinuityOverview */
        ContinuityOverview: {
            /** Completed Requests */
            completed_requests: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Not Recoverable */
            not_recoverable: number;
            /** Open Requests */
            open_requests: number;
            /** Plans */
            plans: number;
            /** Plans Untested 90D */
            plans_untested_90d: number;
            platform_backups: components["schemas"]["PlatformBackupState"];
            /** Rpo Met */
            rpo_met: number;
            /** Rpo Missed */
            rpo_missed: number;
            /** Rto Met */
            rto_met: number;
            /** Rto Missed */
            rto_missed: number;
        };
        /** ControlArea */
        ControlArea: {
            /** Description */
            description: string;
            /** Key */
            key: string;
            /** Measures */
            measures: components["schemas"]["Measure"][];
            /** Title */
            title: string;
        };
        /** CorrelatedSource */
        CorrelatedSource: {
            /** Count */
            count: number;
            /** Endpoints */
            endpoints: number;
            /** Matched Indicator */
            matched_indicator: boolean;
            /** Rules */
            rules: number;
            /** Src Ip */
            src_ip: string;
        };
        /**
         * CorrelationGroup
         * @description Alerts of ONE organization that share a basis within a window.
         */
        CorrelationGroup: {
            /** Alert Ids */
            alert_ids: string[];
            /**
             * Basis
             * @enum {string}
             */
            basis: "shared_observable" | "same_agent_and_rule";
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /** Key */
            key: string;
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            max_severity: components["schemas"]["Severity"];
        };
        /** CorrelationList */
        CorrelationList: {
            /** Items */
            items: components["schemas"]["CorrelationGroup"][];
            /** Window Hours */
            window_hours: number;
        };
        /** CorrelationRunResult */
        CorrelationRunResult: {
            /** Correlated */
            correlated: number;
            /** Failed */
            failed: number;
            /** Joined */
            joined: number;
        };
        /** CountPoint */
        CountPoint: {
            /** Count */
            count: number;
            /** Key */
            key: string;
            /**
             * Label
             * @default
             */
            label: string;
            /**
             * Previous
             * @default null
             */
            previous: number | null;
        };
        /**
         * CountryEstimate
         * @description A country estimate for a public IP from a LOCAL DB-IP Lite index. No indicator leaves the API to produce it.
         */
        CountryEstimate: {
            /**
             * Code
             * @description ISO 3166-1 alpha-2 code
             */
            code: string;
            /**
             * Edition
             * @description Month of the DB-IP Lite edition used
             */
            edition: string;
        };
        /** CredentialBindingCreate */
        CredentialBindingCreate: {
            /**
             * Scope Id
             * Format: uuid
             */
            scope_id: string;
        };
        /** CredentialBindingList */
        CredentialBindingList: {
            /** Items */
            items: components["schemas"]["CredentialBindingView"][];
        };
        /** CredentialBindingView */
        CredentialBindingView: {
            /**
             * Credential Id
             * Format: uuid
             */
            credential_id: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Test Detail
             * @default
             */
            last_test_detail: string;
            /**
             * Last Test State
             * @enum {string}
             */
            last_test_state: "untested" | "succeeded" | "failed";
            /**
             * Last Tested At
             * @default null
             */
            last_tested_at: string | null;
            /**
             * Scope Id
             * Format: uuid
             */
            scope_id: string;
            /** Scope Label */
            scope_label: string;
        };
        /** CredentialCreate */
        CredentialCreate: {
            /**
             * Kind
             * @enum {string}
             */
            kind: "ssh_password" | "ssh_key" | "smb" | "esxi" | "snmp" | "snmp_v3" | "api_key" | "oauth_client";
            /** Name */
            name: string;
            /**
             * Purpose
             * @default vms_scan
             * @enum {string}
             */
            purpose: "vms_scan" | "connector";
            /**
             * Secret
             * @description Write-only: never returned by any API
             */
            secret: string;
            /**
             * Username
             * @default
             */
            username: string;
        };
        /** CredentialList */
        CredentialList: {
            /**
             * Detail
             * @default
             */
            detail: string;
            /** Items */
            items: components["schemas"]["CredentialView"][];
            /**
             * Vault
             * @enum {string}
             */
            vault: "ready" | "unconfigured";
        };
        /**
         * CredentialRevocation
         * @description Operator action (human API). Effective immediately; audited.
         */
        CredentialRevocation: {
            /**
             * Identity Id
             * Format: uuid
             */
            identity_id: string;
            /** Reason */
            reason: string;
        };
        /** CredentialRotate */
        CredentialRotate: {
            /** Secret */
            secret: string;
            /**
             * Username
             * @default null
             */
            username: string | null;
        };
        /** CredentialRotationRequest */
        CredentialRotationRequest: {
            /**
             * Request Id
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            request_id: string;
        };
        /** CredentialRotationResponse */
        CredentialRotationResponse: {
            /** Machine Credential */
            machine_credential: string;
            /**
             * Previous Valid Until
             * Format: date-time
             * @description Overlap window; the old credential stops working after this
             */
            previous_valid_until: string;
        };
        /**
         * CredentialView
         * @description Metadata only. The fingerprint is the first 16 hex characters of HMAC-SHA256(key, secret): it changes on rotation
         *     and proves nothing about the secret itself.
         */
        CredentialView: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Created Label */
            created_label: string;
            /** Fingerprint */
            fingerprint: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "ssh_password" | "ssh_key" | "smb" | "esxi" | "snmp" | "snmp_v3" | "api_key" | "oauth_client";
            /**
             * Last Used At
             * @default null
             */
            last_used_at: string | null;
            /** Name */
            name: string;
            /** Purpose */
            purpose: string;
            /**
             * Revoked At
             * @default null
             */
            revoked_at: string | null;
            /**
             * Rotated At
             * @default null
             */
            rotated_at: string | null;
            /** Use Count */
            use_count: number;
            /** Username */
            username: string;
            /** Version */
            version: number;
        };
        /**
         * Criticality
         * @enum {string}
         */
        Criticality: "low" | "medium" | "high" | "critical";
        /** CtiAdvisoryList */
        CtiAdvisoryList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["CtiAdvisoryView"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /** CtiAdvisoryView */
        CtiAdvisoryView: {
            /** Action */
            action: string;
            /**
             * Created By
             * @default
             */
            created_by: string;
            /**
             * Evidence Strength
             * @enum {string}
             */
            evidence_strength: "public_record" | "multiple_sources" | "analyst_confirmed";
            /**
             * External References
             * @description Vendor and source links; external text is linked, not republished
             */
            external_references: string[];
            /** Id */
            id: string;
            /** Impact */
            impact: string;
            /** Mitigation */
            mitigation: string;
            /**
             * Original Guidance
             * @description True for analyst-written guidance, which is distinct from the external references
             * @default true
             */
            original_guidance: boolean;
            /**
             * Published At
             * @default null
             */
            published_at: string | null;
            /** Recommended Owner */
            recommended_owner: string;
            /**
             * Retracted At
             * @default null
             */
            retracted_at: string | null;
            /**
             * Retraction Reason
             * @default
             */
            retraction_reason: string;
            /**
             * Reviewed By
             * @default
             */
            reviewed_by: string;
            /** Revision */
            revision: number;
            /**
             * Status
             * @enum {string}
             */
            status: "draft" | "published" | "retracted";
            /** Subject Id */
            subject_id: string;
            /** Title */
            title: string;
            /**
             * Urgency
             * @enum {string}
             */
            urgency: "critical" | "high" | "normal";
            /** Urgency Reason */
            urgency_reason: string;
        };
        /** CtiExportCreate */
        CtiExportCreate: {
            /**
             * Dataset
             * @enum {string}
             */
            dataset: "findings" | "watches" | "threat_matches";
        };
        /** CtiExportList */
        CtiExportList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["CtiExportView"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /** CtiExportView */
        CtiExportView: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Credits */
            credits?: string[];
            /**
             * Dataset
             * @enum {string}
             */
            dataset: "findings" | "watches" | "threat_matches";
            /**
             * Downloadable
             * @default false
             */
            downloadable: boolean;
            /**
             * Error
             * @default
             */
            error: string;
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /**
             * Finished At
             * @default null
             */
            finished_at: string | null;
            /** Id */
            id: string;
            /** Requested By */
            requested_by: string;
            /** Row Count */
            row_count: number;
            /**
             * Status
             * @enum {string}
             */
            status: "queued" | "running" | "complete" | "failed" | "expired";
        };
        /** CtiIndicatorList */
        CtiIndicatorList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["IndicatorItem"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /** CtiJob */
        CtiJob: {
            /** Job Id */
            job_id: string;
            /**
             * Status
             * @enum {string}
             */
            status: "queued" | "running" | "complete" | "failed" | "expired";
        };
        /** CtiListMeta */
        CtiListMeta: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /** CtiNotificationList */
        CtiNotificationList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["CtiNotificationView"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Recent Failures */
            recent_failures: number;
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /** CtiNotificationUpdate */
        CtiNotificationUpdate: {
            /**
             * Acknowledged
             * @default null
             */
            acknowledged: boolean | null;
            /**
             * Muted
             * @default null
             */
            muted: boolean | null;
        };
        /** CtiNotificationView */
        CtiNotificationView: {
            /** Acknowledged */
            acknowledged: boolean;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Delivery
             * @enum {string}
             */
            delivery: "delivered" | "failed";
            /** Entity Id */
            entity_id: string;
            /** Entity Type */
            entity_type: string;
            /** Id */
            id: string;
            /** Muted */
            muted: boolean;
            /** Open Link */
            open_link: string;
            /** Summary */
            summary: string;
            /** Watch Id */
            watch_id: string;
        };
        /** CtiReportCreate */
        CtiReportCreate: {
            /**
             * Days
             * @default 7
             */
            days: number;
            /**
             * End
             * @description UTC, exclusive
             * @default null
             */
            end: string | null;
            /**
             * Kind
             * @default brief
             * @enum {string}
             */
            kind: "brief" | "report";
            /**
             * Start
             * @description UTC, inclusive. With `end` it replaces `days`
             * @default null
             */
            start: string | null;
            /**
             * Title
             * @default
             */
            title: string;
        };
        /** CtiReportList */
        CtiReportList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["CtiReportView"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /** CtiReportView */
        CtiReportView: {
            /**
             * Body
             * @default null
             */
            body: {
                [key: string]: unknown;
            } | null;
            /** Counts */
            counts?: {
                [key: string]: unknown;
            };
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Credits */
            credits?: string[];
            /**
             * Error
             * @default
             */
            error: string;
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /**
             * Finished At
             * @default null
             */
            finished_at: string | null;
            /** Id */
            id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "brief" | "report";
            /**
             * Period End
             * Format: date-time
             */
            period_end: string;
            /**
             * Period Start
             * Format: date-time
             */
            period_start: string;
            /** Requested By */
            requested_by: string;
            /**
             * Scheduled
             * @default false
             */
            scheduled: boolean;
            /**
             * Status
             * @enum {string}
             */
            status: "queued" | "running" | "complete" | "failed" | "expired";
            /** Title */
            title: string;
        };
        /** CtiScheduleCreate */
        CtiScheduleCreate: {
            /**
             * Cadence
             * @enum {string}
             */
            cadence: "daily" | "weekly" | "monthly";
            /**
             * Kind
             * @enum {string}
             */
            kind: "brief" | "report";
        };
        /** CtiScheduleList */
        CtiScheduleList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["CtiScheduleView"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /** CtiScheduleUpdate */
        CtiScheduleUpdate: {
            /** Paused */
            paused: boolean;
        };
        /** CtiScheduleView */
        CtiScheduleView: {
            /**
             * Cadence
             * @enum {string}
             */
            cadence: "daily" | "weekly" | "monthly";
            /**
             * Delivery
             * @default in_app_link
             * @constant
             */
            delivery: "in_app_link";
            /** Id */
            id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "brief" | "report";
            /**
             * Next Run At
             * Format: date-time
             */
            next_run_at: string;
            /** Paused */
            paused: boolean;
        };
        /** CtiTrendPoint */
        CtiTrendPoint: {
            /**
             * Additions
             * @description Distinct CVEs published that day; null marks a gap
             * @default null
             */
            additions: number | null;
            /**
             * Day
             * Format: date
             */
            day: string;
            /**
             * Matches
             * @description Tenant matches observed that day; null marks a gap
             * @default null
             */
            matches: number | null;
        };
        /** CveAffected */
        CveAffected: {
            /**
             * Cpe
             * @default
             */
            cpe: string;
            /** Product */
            product: string;
            /**
             * Review
             * @description True when the version match is incomplete and must stay under review
             */
            review: boolean;
            /** Source */
            source: string;
            /**
             * Status
             * @enum {string}
             */
            status: "affected" | "unaffected" | "unknown";
            /** Vendor */
            vendor: string;
            /**
             * Version End
             * @default
             */
            version_end: string;
            /**
             * Version Exact
             * @default
             */
            version_exact: string;
            /**
             * Version Start
             * @default
             */
            version_start: string;
        };
        /** CveDetail */
        CveDetail: {
            /** Affected */
            affected: components["schemas"]["CveAffected"][];
            /** Attribution */
            attribution: string[];
            /** Cve Id */
            cve_id: string;
            /** Description */
            description: string;
            /** Kev */
            kev: boolean;
            /**
             * Kev Action
             * @default
             */
            kev_action: string;
            /**
             * Kev Added
             * @default null
             */
            kev_added: string | null;
            /**
             * Kev Due
             * @default null
             */
            kev_due: string | null;
            /**
             * Kev Due Label
             * @description Names the owner of the deadline: an external (CISA) date, never an internal target
             * @default
             */
            kev_due_label: string;
            /**
             * Modified At
             * @default null
             */
            modified_at: string | null;
            /**
             * Published At
             * @default null
             */
            published_at: string | null;
            /**
             * Score
             * @default null
             */
            score: number | null;
            /**
             * Severity
             * @enum {string}
             */
            severity: "unscored" | "none" | "low" | "medium" | "high" | "critical";
            /** Sources */
            sources: string[];
            /**
             * State
             * @enum {string}
             */
            state: "published" | "rejected";
            /** Statements */
            statements: components["schemas"]["CveStatement"][];
            /** Title */
            title: string;
        };
        /**
         * CveImport
         * @description Import CVE intelligence from a file the analyst obtained (records, or a CISA KEV catalog JSON document).
         *     NovrSOC does not fetch feeds itself here; the Server 1 feeder can deliver STIX vulnerabilities.
         */
        CveImport: {
            /**
             * Kev Catalog
             * @default null
             */
            kev_catalog: {
                [key: string]: unknown;
            } | null;
            /**
             * Records
             * @default []
             */
            records: components["schemas"]["CveRecordIn"][];
            /** Source */
            source: string;
        };
        /** CveImportResult */
        CveImportResult: {
            /** Imported */
            imported: number;
            /**
             * Skipped
             * @default []
             */
            skipped: string[];
        };
        /** CveIntelList */
        CveIntelList: {
            /**
             * Finding Cves Without Intel
             * @description CVEs in open findings with no intelligence record
             * @default []
             */
            finding_cves_without_intel: string[];
            /** Items */
            items: components["schemas"]["CveIntelView"][];
        };
        /** CveIntelView */
        CveIntelView: {
            /**
             * Actors
             * @description Actors linked to the CVE in this organization, with their association
             * @default []
             */
            actors: string[];
            /** Affected Assets */
            affected_assets: number;
            /**
             * Captured At
             * Format: date-time
             */
            captured_at: string;
            /** Cve Id */
            cve_id: string;
            /**
             * Cvss V3
             * @default null
             */
            cvss_v3: number | null;
            /**
             * Cvss Vector
             * @default null
             */
            cvss_vector: string | null;
            /** Description */
            description: string;
            /**
             * Epss
             * @default null
             */
            epss: number | null;
            /**
             * Epss Date
             * @default null
             */
            epss_date: string | null;
            /**
             * Epss Percentile
             * @description FIRST EPSS percentile (EPSS is not a risk score)
             * @default null
             */
            epss_percentile: number | null;
            /** Kev */
            kev: boolean;
            /**
             * Kev Added
             * @default null
             */
            kev_added: string | null;
            /**
             * Kev Due Date
             * @description CISA KEV due date
             * @default null
             */
            kev_due_date: string | null;
            /**
             * Kev Required Action
             * @default null
             */
            kev_required_action: string | null;
            /**
             * Open Findings
             * @description This organization's open VMS findings that name the CVE
             */
            open_findings: number;
            /**
             * Published
             * @default null
             */
            published: string | null;
            /** Snapshots */
            snapshots: number;
            /** Source */
            source: string;
        };
        /** CveItem */
        CveItem: {
            /** Cve Id */
            cve_id: string;
            /** Kev */
            kev: boolean;
            /**
             * Modified At
             * @default null
             */
            modified_at: string | null;
            /**
             * Published At
             * @default null
             */
            published_at: string | null;
            /**
             * Score
             * @default null
             */
            score: number | null;
            /**
             * Severity
             * @enum {string}
             */
            severity: "unscored" | "none" | "low" | "medium" | "high" | "critical";
            /** Sources */
            sources: string[];
            /**
             * State
             * @enum {string}
             */
            state: "published" | "rejected";
            /** Title */
            title: string;
        };
        /** CveList */
        CveList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["CveItem"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /** CveRecordIn */
        CveRecordIn: {
            /** Cve Id */
            cve_id: string;
            /**
             * Cvss V3
             * @default null
             */
            cvss_v3: number | null;
            /**
             * Cvss Vector
             * @default null
             */
            cvss_vector: string | null;
            /**
             * Description
             * @default
             */
            description: string;
            /**
             * Epss
             * @default null
             */
            epss: number | null;
            /**
             * Kev
             * @default false
             */
            kev: boolean;
            /**
             * Kev Added
             * @default null
             */
            kev_added: string | null;
            /**
             * Published
             * @default null
             */
            published: string | null;
        };
        /** CveStatement */
        CveStatement: {
            /** Cvss */
            cvss: components["schemas"]["CvssScore"][];
            /**
             * Modified At
             * @default null
             */
            modified_at: string | null;
            /**
             * Published At
             * @default null
             */
            published_at: string | null;
            /** References */
            references: string[];
            /**
             * Revision Observed At
             * @default null
             */
            revision_observed_at: string | null;
            /** Source */
            source: string;
            /** Weaknesses */
            weaknesses: string[];
        };
        /** CvssScore */
        CvssScore: {
            /**
             * Score
             * @default null
             */
            score: number | null;
            /**
             * Scorer
             * @default
             */
            scorer: string;
            /**
             * Severity
             * @default
             */
            severity: string;
            /** Source */
            source: string;
            /**
             * Vector
             * @default
             */
            vector: string;
            /** Version */
            version: string;
        };
        /** DashboardCard */
        DashboardCard: {
            /** Key */
            key: string;
            /** Label */
            label: string;
            /**
             * Link
             * @description The filtered list this count opens; the list shows the same count under the same filters
             */
            link: string;
            /**
             * State
             * @default ok
             * @enum {string}
             */
            state: "ok" | "connect_source";
            /**
             * Value
             * @description Null when the card has no source yet
             * @default null
             */
            value: number | null;
        };
        /** DashboardView */
        DashboardView: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Cards */
            cards: components["schemas"]["DashboardCard"][];
            /** Notices */
            notices?: string[];
            /**
             * Since
             * Format: date-time
             */
            since: string;
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Window Days */
            window_days: number;
        };
        /** DataExportCreate */
        DataExportCreate: {
            /**
             * Dataset
             * @enum {string}
             */
            dataset: "alerts" | "cases" | "vms_findings" | "assets" | "audit_events" | "ti_indicators";
            /**
             * Expires In Days
             * @default 7
             */
            expires_in_days: number;
            /**
             * Format
             * @default csv
             * @enum {string}
             */
            format: "csv" | "json";
            /** Justification */
            justification: string;
            /**
             * Period End
             * Format: date-time
             */
            period_end: string;
            /**
             * Period Start
             * Format: date-time
             */
            period_start: string;
            /**
             * Recipient
             * @description Who receives the export (organization or role)
             */
            recipient: string;
        };
        /** DataExportList */
        DataExportList: {
            /** Items */
            items: components["schemas"]["DataExportView"][];
            /** Max Rows */
            max_rows: number;
        };
        /** DataExportView */
        DataExportView: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Dataset
             * @enum {string}
             */
            dataset: "alerts" | "cases" | "vms_findings" | "assets" | "audit_events" | "ti_indicators";
            /** Downloads */
            downloads: number;
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /**
             * Format
             * @enum {string}
             */
            format: "csv" | "json";
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Justification */
            justification: string;
            /**
             * Period End
             * Format: date-time
             */
            period_end: string;
            /**
             * Period Start
             * Format: date-time
             */
            period_start: string;
            /** Recipient */
            recipient: string;
            requested_by: components["schemas"]["ActorRef"];
            /** Row Count */
            row_count: number;
            /** Sha256 */
            sha256: string;
            /**
             * State
             * @enum {string}
             */
            state: "available" | "expired" | "revoked";
            /** Truncated */
            truncated: boolean;
        };
        /** DayPoint */
        DayPoint: {
            /**
             * Critical
             * @default 0
             */
            critical: number;
            /** Day */
            day: string;
            /**
             * High
             * @default 0
             */
            high: number;
            /**
             * Low
             * @default 0
             */
            low: number;
            /**
             * Medium
             * @default 0
             */
            medium: number;
            /** Total */
            total: number;
        };
        /** DeliveryList */
        DeliveryList: {
            /** By Status */
            by_status: {
                [key: string]: number;
            };
            /** Items */
            items: components["schemas"]["DeliveryView"][];
        };
        /** DeliveryView */
        DeliveryView: {
            /** Attempts */
            attempts: number;
            /**
             * Channel
             * @enum {string}
             */
            channel: "email" | "in_app";
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Delivered At
             * @default null
             */
            delivered_at: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Error
             * @default
             */
            last_error: string;
            /**
             * Next Attempt At
             * Format: date-time
             */
            next_attempt_at: string;
            /** Recipient Label */
            recipient_label: string;
            /**
             * Report Id
             * Format: uuid
             */
            report_id: string;
            /**
             * Schedule Id
             * @default null
             */
            schedule_id: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "pending" | "sent" | "failed" | "skipped";
        };
        /** DependencyCheck */
        DependencyCheck: {
            /**
             * Detail
             * @description Never a secret, URL with credentials, or raw response body
             * @default
             */
            detail: string;
            /** Name */
            name: string;
            state: components["schemas"]["HealthState"];
        };
        /** DeviceAssessment */
        DeviceAssessment: {
            /**
             * Agent Id
             * @default null
             */
            agent_id: string | null;
            /**
             * Asset Id
             * @default null
             */
            asset_id: string | null;
            /**
             * Completed At
             * @default null
             */
            completed_at: string | null;
            /**
             * Hostname
             * @default null
             */
            hostname: string | null;
            /**
             * Inventory At
             * @default null
             */
            inventory_at: string | null;
            /**
             * Scan Id
             * @default null
             */
            scan_id: string | null;
            /**
             * Ticket Id
             * Format: uuid
             */
            ticket_id: string;
        };
        /** DeviceAssessmentList */
        DeviceAssessmentList: {
            /** Items */
            items: components["schemas"]["DeviceAssessment"][];
        };
        /**
         * DeviceEvidence
         * @description What the installer observed about the host. Evidence only: the server decides which asset it may bind to.
         */
        DeviceEvidence: {
            /**
             * Addresses
             * @default []
             */
            addresses: string[];
            /**
             * Architecture
             * @default
             */
            architecture: string;
            /**
             * Hardware Uuid
             * @default null
             */
            hardware_uuid: string | null;
            /**
             * Macs
             * @default []
             */
            macs: string[];
            /**
             * Platform
             * @default
             */
            platform: string;
            /**
             * Serial
             * @default null
             */
            serial: string | null;
        };
        /** DeviceInstallerRequest */
        DeviceInstallerRequest: {
            /**
             * Os
             * @enum {string}
             */
            os: "windows" | "linux" | "macos";
            /** Ticket */
            ticket: string;
        };
        /** DeviceLink */
        DeviceLink: {
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /**
             * Ticket Id
             * Format: uuid
             */
            ticket_id: string;
            /** Url */
            url: string;
        };
        /** DeviceLinkRequest */
        DeviceLinkRequest: {
            /**
             * Network Requested
             * @default false
             */
            network_requested: boolean;
        };
        /** DiscoveredAck */
        DiscoveredAck: {
            /** Pending Authorization */
            pending_authorization: number;
            /** Protected Network */
            protected_network: number;
            /** Received */
            received: number;
            /** Refused Out Of Scope */
            refused_out_of_scope: number;
            /** Registered */
            registered: number;
            /**
             * Replayed
             * @default false
             */
            replayed: boolean;
            /** Shared Address */
            shared_address: number;
        };
        /** DiscoveredBatch */
        DiscoveredBatch: {
            /**
             * Batch Id
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            batch_id: string;
            /** Hosts */
            hosts: components["schemas"]["DiscoveredHostObservation"][];
        };
        /** DiscoveredHost */
        DiscoveredHost: {
            address: components["schemas"]["SiteScopedAddress"];
            /**
             * Mac
             * @default null
             */
            mac: string | null;
            /**
             * Method
             * @enum {string}
             */
            method: "arp" | "icmp" | "tcp_connect" | "passive";
            /**
             * Observed At
             * Format: date-time
             */
            observed_at: string;
            /**
             * Open Ports
             * @default []
             */
            open_ports: number[];
        };
        /** DiscoveredHostList */
        DiscoveredHostList: {
            /** By Decision */
            by_decision: {
                [key: string]: number;
            };
            /** Items */
            items: components["schemas"]["DiscoveredHostView"][];
            /** Total */
            total: number;
        };
        /** DiscoveredHostObservation */
        DiscoveredHostObservation: {
            /**
             * Addresses
             * @default []
             */
            addresses: string[];
            /**
             * Attributes
             * @default {}
             */
            attributes: {
                [key: string]: string | number | boolean | string[];
            };
            /** Host */
            host: string;
            /**
             * Services
             * @default []
             */
            services: components["schemas"]["DiscoveredService"][];
            /**
             * Source
             * @enum {string}
             */
            source: "nmap" | "subfinder" | "dnsx" | "httpx";
        };
        /** DiscoveredHostReport */
        DiscoveredHostReport: {
            /** Address */
            address: string;
            /**
             * Hostname
             * @default
             */
            hostname: string;
            /**
             * Mac
             * @default
             */
            mac: string;
            /**
             * Rtt Ms
             * @default null
             */
            rtt_ms: number | null;
            /**
             * Services
             * @default []
             */
            services: components["schemas"]["DiscoveredServiceReport"][];
            /**
             * Ttl
             * @default null
             */
            ttl: number | null;
        };
        /** DiscoveredHostView */
        DiscoveredHostView: {
            /** Addresses */
            addresses: string[];
            /**
             * Asset Id
             * @default null
             */
            asset_id: string | null;
            /**
             * Attributes
             * @default {}
             */
            attributes: {
                [key: string]: string | number | boolean | string[];
            };
            /**
             * Decision
             * @enum {string}
             */
            decision: "registered" | "pending_authorization" | "protected_network" | "shared_address";
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /** Host */
            host: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            /** Reason */
            reason: string;
            /**
             * Scope Id
             * @default null
             */
            scope_id: string | null;
            /**
             * Source
             * @enum {string}
             */
            source: "nmap" | "subfinder" | "dnsx" | "httpx" | "greenbone" | "wazuh";
        };
        /** DiscoveredService */
        DiscoveredService: {
            /**
             * Name
             * @default
             */
            name: string;
            /** Port */
            port: number;
            /**
             * Product
             * @default
             */
            product: string;
            /**
             * Protocol
             * @default tcp
             * @enum {string}
             */
            protocol: "tcp" | "udp";
            /**
             * Version
             * @default
             */
            version: string;
        };
        /** DiscoveredServiceReport */
        DiscoveredServiceReport: {
            /**
             * Banner
             * @default
             */
            banner: string;
            /** Port */
            port: number;
            /**
             * Protocol
             * @default tcp
             * @constant
             */
            protocol: "tcp";
        };
        /** DiscoveryAck */
        DiscoveryAck: {
            /** Accepted */
            accepted: number;
            /**
             * Cancelled
             * @default false
             */
            cancelled: boolean;
        };
        /** DiscoveryReport */
        DiscoveryReport: {
            /** Hosts */
            hosts: components["schemas"]["DiscoveredHost"][];
            /**
             * Report Id
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            report_id: string;
        };
        /**
         * DiscoveryRunCreate
         * @description Start one discovery run. It probes only addresses inside approved ranges, from the connector, and authorizes no scanning.
         */
        DiscoveryRunCreate: {
            /**
             * Cidrs
             * @description Approved ranges to discover; empty means every approved range
             * @default []
             */
            cidrs: string[];
            /**
             * Confirm
             * @description Explicit confirmation that the network owner expects this discovery
             * @constant
             */
            confirm: true;
            /**
             * Profile
             * @description hosts = find live hosts only; common/web/extended also test a fixed list of TCP ports
             * @default common
             * @enum {string}
             */
            profile: "hosts" | "common" | "web" | "extended";
        };
        /** DiscoveryRunList */
        DiscoveryRunList: {
            /** Items */
            items: components["schemas"]["DiscoveryRunView"][];
        };
        /** DiscoveryRunView */
        DiscoveryRunView: {
            /**
             * Addresses Probed
             * @default 0
             */
            addresses_probed: number;
            /**
             * Addresses Total
             * @default 0
             */
            addresses_total: number;
            /** Cidrs */
            cidrs: string[];
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * Finished At
             * @default null
             */
            finished_at: string | null;
            /**
             * Hosts Up
             * @default 0
             */
            hosts_up: number;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Progress At
             * @default null
             */
            last_progress_at: string | null;
            /**
             * Network Id
             * Format: uuid
             */
            network_id: string;
            /**
             * Profile
             * @enum {string}
             */
            profile: "hosts" | "common" | "web" | "extended";
            /**
             * Requested Label
             * @default
             */
            requested_label: string;
            /**
             * Services Open
             * @default 0
             */
            services_open: number;
            /**
             * Started At
             * @default null
             */
            started_at: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "queued" | "running" | "completed" | "partial" | "failed" | "cancelled";
        };
        /**
         * DiscoveryTask
         * @description What a connector is asked to do. Bounded and fixed-shape: ranges (always inside approved ranges), a fixed list of TCP ports, a host limit.
         */
        DiscoveryTask: {
            /** Cidrs */
            cidrs: string[];
            /** Max Addresses */
            max_addresses: number;
            /** Ports */
            ports: number[];
            /**
             * Run Id
             * Format: uuid
             */
            run_id: string;
        };
        /** DmarcAggregateReport */
        DmarcAggregateReport: {
            /**
             * Domain Id
             * Format: uuid
             */
            domain_id: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Messages Failing */
            messages_failing: number;
            /** Messages Total */
            messages_total: number;
            /**
             * Period End
             * Format: date-time
             */
            period_end: string;
            /**
             * Period Start
             * Format: date-time
             */
            period_start: string;
            /** Report Id */
            report_id: string;
            /** Reporter */
            reporter: string;
        };
        /** DmarcRecord */
        DmarcRecord: {
            /** Count */
            count: number;
            /** Disposition */
            disposition: string;
            /** Dkim */
            dkim: string;
            /** Header From */
            header_from: string;
            /** Source Ip */
            source_ip: string;
            /** Spf */
            spf: string;
        };
        /** DmarcReportList */
        DmarcReportList: {
            /** Items */
            items: components["schemas"]["DmarcReportView"][];
        };
        /** DmarcReportView */
        DmarcReportView: {
            /** Domain */
            domain: string;
            /**
             * Domain Id
             * Format: uuid
             */
            domain_id: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Messages Failing */
            messages_failing: number;
            /** Messages Total */
            messages_total: number;
            /**
             * Period End
             * Format: date-time
             */
            period_end: string;
            /**
             * Period Start
             * Format: date-time
             */
            period_start: string;
            /**
             * Published Policy
             * @default null
             */
            published_policy: string | null;
            /**
             * Records
             * @default []
             */
            records: components["schemas"]["DmarcRecord"][];
            /** Report Id */
            report_id: string;
            /** Reporter */
            reporter: string;
            /** Source */
            source: string;
        };
        /**
         * DmarcUpload
         * @description An aggregate (RUA) report as XML text, uploaded by a user or the test adapter. DTDs and entities are refused.
         */
        DmarcUpload: {
            /**
             * Source
             * @default upload
             */
            source: string;
            /** Xml */
            xml: string;
        };
        /** EmailAnalytics */
        EmailAnalytics: {
            /** Authentication Failures */
            authentication_failures: {
                [key: string]: number;
            };
            /**
             * Bucket
             * @enum {string}
             */
            bucket: "day" | "week";
            /** By Action */
            by_action: {
                [key: string]: number;
            };
            /** Days */
            days: number;
            /** Dmarc Failing */
            dmarc_failing: number;
            /** Dmarc Messages */
            dmarc_messages: number;
            /** Domains By Policy */
            domains_by_policy: {
                [key: string]: number;
            };
            /** Events */
            events: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Investigations By Status */
            investigations_by_status: {
                [key: string]: number;
            };
            /**
             * Notes
             * @default []
             */
            notes: string[];
            /** Top Sender Domains */
            top_sender_domains: {
                [key: string]: number;
            };
            /** Trend */
            trend: components["schemas"]["TrendBucket"][];
        };
        /** EmailDomain */
        EmailDomain: {
            /**
             * Dkim Selectors Found
             * @default []
             */
            dkim_selectors_found: string[];
            /**
             * Dmarc Policy
             * @default null
             */
            dmarc_policy: ("none" | "quarantine" | "reject" | "missing") | null;
            /** Domain */
            domain: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Checked At
             * @default null
             */
            last_checked_at: string | null;
            /**
             * Spf Valid
             * @default null
             */
            spf_valid: boolean | null;
            /**
             * Verification
             * @enum {string}
             */
            verification: "pending" | "verified" | "failed";
            /** Verification Txt Name */
            verification_txt_name: string;
        };
        /**
         * EmailDomainCheck
         * @description SPF, DKIM (known selectors), DMARC and MX of one domain over DNS-over-HTTPS, with the evidence of each finding.
         */
        EmailDomainCheck: {
            /**
             * Checked At
             * Format: date-time
             */
            checked_at: string;
            /** Dkim */
            dkim: {
                [key: string]: unknown;
            }[];
            /**
             * Dkim Note
             * @default
             */
            dkim_note: string;
            /** Dmarc */
            dmarc: {
                [key: string]: unknown;
            };
            /** Domain */
            domain: string;
            /** Mx */
            mx: string[];
            /** Score */
            score: number;
            /** Spf */
            spf: {
                [key: string]: unknown;
            };
            /**
             * Status
             * @enum {string}
             */
            status: "healthy" | "warning" | "critical";
        };
        /** EmailDomainCreate */
        EmailDomainCreate: {
            /** Domain */
            domain: string;
        };
        /** EmailDomainList */
        EmailDomainList: {
            /** Items */
            items: components["schemas"]["EmailDomain"][];
        };
        /** EmailEventList */
        EmailEventList: {
            /** Connectors */
            connectors: number;
            /** Items */
            items: components["schemas"]["EmailEventView"][];
            /**
             * State
             * @enum {string}
             */
            state: "collecting" | "no_connector" | "no_events";
        };
        /** EmailEventTriage */
        EmailEventTriage: {
            /** Note */
            note: string;
            /**
             * Status
             * @enum {string}
             */
            status: "investigating" | "confirmed" | "dismissed";
        };
        /** EmailEventView */
        EmailEventView: {
            /** Action */
            action: string;
            /** Action By */
            action_by: string;
            /**
             * Alert Id
             * @description The canonical alert of a promoted high/critical event
             * @default null
             */
            alert_id: string | null;
            /**
             * Case Id
             * @default null
             */
            case_id: string | null;
            /** Categories */
            categories: string[];
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Provider */
            provider: string;
            /**
             * Received At
             * Format: date-time
             */
            received_at: string;
            /** Recipient */
            recipient: string;
            /**
             * Risk
             * @enum {string}
             */
            risk: "informational" | "low" | "medium" | "high" | "critical";
            /** Risk Signals */
            risk_signals: {
                [key: string]: unknown;
            }[];
            /** Sender */
            sender: string;
            /** Sender Domain */
            sender_domain: string;
            /**
             * Source Ip
             * @default null
             */
            source_ip: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "new" | "investigating" | "confirmed" | "dismissed";
            /** Subject */
            subject: string;
            /** Urls */
            urls: {
                [key: string]: unknown;
            }[];
        };
        /** EmailInvestigation */
        EmailInvestigation: {
            /**
             * Case Id
             * @default null
             */
            case_id: string | null;
            /** Correlation Key */
            correlation_key: string;
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "phishing_domain" | "dmarc_source" | "shared_url_domain";
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            /** Message Count */
            message_count: number;
            /** Recipient Count */
            recipient_count: number;
            /**
             * Status
             * @enum {string}
             */
            status: "open" | "confirmed" | "dismissed" | "closed";
            /** Title */
            title: string;
        };
        /** EmailInvestigationDetail */
        EmailInvestigationDetail: {
            /**
             * Case Id
             * @default null
             */
            case_id: string | null;
            /** Correlation Key */
            correlation_key: string;
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "phishing_domain" | "dmarc_source" | "shared_url_domain";
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            /** Lookups */
            lookups: components["schemas"]["InvestigationLookup"][];
            /** Message Count */
            message_count: number;
            /** Messages */
            messages: components["schemas"]["InvestigationMessage"][];
            /** Providers */
            providers: components["schemas"]["InvestigationProviderState"][];
            /** Recipient Count */
            recipient_count: number;
            /**
             * Status
             * @enum {string}
             */
            status: "open" | "confirmed" | "dismissed" | "closed";
            /** Timeline */
            timeline: components["schemas"]["InvestigationTimelineEntry"][];
            /** Title */
            title: string;
        };
        /** EmailInvestigationList */
        EmailInvestigationList: {
            /** Items */
            items: components["schemas"]["EmailInvestigation"][];
        };
        /**
         * EmergencyStopRequest
         * @description Turn the organization's emergency stop on or off (soar:manage). Always audited, always with a reason.
         */
        EmergencyStopRequest: {
            /** Active */
            active: boolean;
            /** Reason */
            reason: string;
        };
        /** EndpointDetail */
        EndpointDetail: {
            endpoint: components["schemas"]["EndpointSummary"];
            sca: components["schemas"]["ScaSummary"];
            source: components["schemas"]["ConnectorState"];
            vulnerabilities: components["schemas"]["VulnerabilitySummary"];
        };
        /** EndpointInventory */
        EndpointInventory: {
            /**
             * By Status
             * @default {}
             */
            by_status: {
                [key: string]: number;
            };
            /** Items */
            items: components["schemas"]["EndpointSummary"][];
            /**
             * Mapped Groups
             * @description Wazuh agent groups mapped to this organization
             */
            mapped_groups: number;
            source: components["schemas"]["ConnectorState"];
        };
        /** EndpointOs */
        EndpointOs: {
            /**
             * Name
             * @default null
             */
            name: string | null;
            /**
             * Platform
             * @default null
             */
            platform: string | null;
            /**
             * Support
             * @default unknown
             * @enum {string}
             */
            support: "supported" | "unsupported" | "unknown";
            /**
             * Version
             * @default null
             */
            version: string | null;
        };
        /** EndpointSummary */
        EndpointSummary: {
            /** Agent Id */
            agent_id: string;
            /**
             * Agent Version
             * @default null
             */
            agent_version: string | null;
            /** Groups */
            groups: string[];
            /**
             * Ip
             * @default null
             */
            ip: string | null;
            /**
             * Last Keepalive At
             * @default null
             */
            last_keepalive_at: string | null;
            /** Name */
            name: string;
            os: components["schemas"]["EndpointOs"];
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "disconnected" | "never_connected" | "pending";
        };
        /**
         * EngineLayer
         * @description One verification layer. `unknown` means nothing has reported it: the platform never fills a layer in by assumption.
         */
        EngineLayer: {
            /**
             * At
             * @default null
             */
            at: string | null;
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * State
             * @enum {string}
             */
            state: "ok" | "degraded" | "fail" | "unknown" | "not_applicable";
        };
        /** EngineMatrix */
        EngineMatrix: {
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Items */
            items: components["schemas"]["EngineRow"][];
            /**
             * Note
             * @default
             */
            note: string;
        };
        /**
         * EngineReport
         * @description What a worker itself verified about an engine: one layer, with its plain detail (never a secret or a raw response).
         */
        EngineReport: {
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * Engine
             * @enum {string}
             */
            engine: "nmap" | "subfinder" | "dnsx" | "httpx" | "greenbone" | "nuclei";
            /**
             * Layer
             * @enum {string}
             */
            layer: "installed" | "reachable" | "authenticated" | "functional";
            /**
             * State
             * @enum {string}
             */
            state: "ok" | "degraded" | "fail";
            /**
             * Version
             * @default
             */
            version: string;
        };
        /** EngineReportBatch */
        EngineReportBatch: {
            /** Reports */
            reports: components["schemas"]["EngineReport"][];
        };
        /** EngineRow */
        EngineRow: {
            authenticated: components["schemas"]["EngineLayer"];
            /** Enabled */
            enabled: boolean;
            end_to_end: components["schemas"]["EngineLayer"];
            /**
             * Engine
             * @enum {string}
             */
            engine: "nmap" | "subfinder" | "dnsx" | "httpx" | "greenbone" | "wazuh" | "nuclei";
            functional: components["schemas"]["EngineLayer"];
            installed: components["schemas"]["EngineLayer"];
            reachable: components["schemas"]["EngineLayer"];
            /** Role */
            role: string;
            /**
             * Version
             * @default
             */
            version: string;
        };
        /** EnrichRequest */
        EnrichRequest: {
            /**
             * Refresh
             * @default false
             */
            refresh: boolean;
            /**
             * Type
             * @enum {string}
             */
            type: "ipv4" | "ipv6" | "domain" | "url" | "sha256";
            /** Value */
            value: string;
        };
        /** EnrichmentConsentSet */
        EnrichmentConsentSet: {
            /**
             * Consent Note
             * @default
             */
            consent_note: string;
            /** Enabled */
            enabled: boolean;
        };
        /** EnrichmentProviderList */
        EnrichmentProviderList: {
            /** Items */
            items: components["schemas"]["EnrichmentProviderState"][];
        };
        /** EnrichmentProviderState */
        EnrichmentProviderState: {
            /**
             * Consent Note
             * @default
             */
            consent_note: string;
            /** Consented */
            consented: boolean;
            /** Credential Present */
            credential_present: boolean;
            /**
             * Decided At
             * @default null
             */
            decided_at: string | null;
            /** Label */
            label: string;
            /** Note */
            note: string;
            /** Provider */
            provider: string;
            /** Sends */
            sends: string;
            /**
             * State
             * @enum {string}
             */
            state: "ready" | "needs_consent" | "no_credential" | "not_implemented";
            /** Types */
            types: string[];
        };
        /** EnrichmentResponse */
        EnrichmentResponse: {
            /**
             * Note
             * @default No hit is not proof of safety; an unavailable or timed-out provider did not answer.
             */
            note: string;
            /** Results */
            results: components["schemas"]["EnrichmentResult"][];
            /** Type */
            type: string;
            /** Value */
            value: string;
        };
        /** EnrichmentResult */
        EnrichmentResult: {
            /**
             * Cached
             * @default false
             */
            cached: boolean;
            /**
             * Detail
             * @default {}
             */
            detail: {
                [key: string]: unknown;
            };
            /** Label */
            label: string;
            /**
             * Observed At
             * @default null
             */
            observed_at: string | null;
            /**
             * Outcome
             * @enum {string}
             */
            outcome: "hit" | "no_hit" | "timeout" | "unavailable" | "rate_limited" | "not_enabled" | "not_configured";
            /** Provider */
            provider: string;
            /**
             * Score
             * @default null
             */
            score: number | null;
            /**
             * Verdict
             * @enum {string}
             */
            verdict: "malicious" | "suspicious" | "benign" | "unknown";
        };
        /** EnrollmentGrant */
        EnrollmentGrant: {
            /**
             * Enrollment Code
             * @description Shown once. Single use. Expires.
             */
            enrollment_code: string;
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /**
             * Grant Id
             * Format: uuid
             */
            grant_id: string;
            /**
             * Site Id
             * Format: uuid
             */
            site_id: string;
        };
        /**
         * EnrollmentGrantCreate
         * @description Operator request (human API, permission service_identities:manage, active org applies).
         */
        EnrollmentGrantCreate: {
            /** Capabilities */
            capabilities: components["schemas"]["Capability"][];
            /**
             * Expires In Minutes
             * @default 60
             */
            expires_in_minutes: number;
            /** Name */
            name: string;
            /**
             * Site Id
             * Format: uuid
             */
            site_id: string;
        };
        /**
         * EnrollmentRequest
         * @description Collector -> API, authenticated by the enrollment code only. No org/site fields: they come from the grant.
         */
        EnrollmentRequest: {
            /** Capabilities */
            capabilities: components["schemas"]["Capability"][];
            /** Collector Version */
            collector_version: string;
            /** Enrollment Code */
            enrollment_code: string;
            /**
             * Host Fingerprint
             * @description Stable host id (e.g. sha256 of machine-id); binds the credential to one host
             */
            host_fingerprint: string;
        };
        /** EnrollmentResponse */
        EnrollmentResponse: {
            /** Config Version */
            config_version: number;
            /** Granted Capabilities */
            granted_capabilities: components["schemas"]["Capability"][];
            /**
             * Identity Id
             * Format: uuid
             */
            identity_id: string;
            /**
             * Machine Credential
             * @description nsk_<id>.<secret>; shown once; store with 0600 permissions
             */
            machine_credential: string;
            /**
             * Site Id
             * Format: uuid
             */
            site_id: string;
        };
        /** EntityDetail */
        EntityDetail: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Attribution */
            attribution?: string[];
            /** Attrs */
            attrs?: {
                [key: string]: unknown;
            };
            /** Description */
            description: string;
            entity: components["schemas"]["EntityItem"];
            /** Indicators */
            indicators: number;
            /**
             * Pending Alias Review
             * @description Names this entity shares with another group; they are NOT merged
             */
            pending_alias_review?: string[];
            /** Relationships */
            relationships: components["schemas"]["RelationItem"][];
        };
        /** EntityItem */
        EntityItem: {
            /** Aliases */
            aliases?: string[];
            /**
             * Code
             * @default
             */
            code: string;
            /**
             * Domain
             * @default
             */
            domain: string;
            /**
             * First Seen
             * @default null
             */
            first_seen: string | null;
            /** Id */
            id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "actor" | "malware" | "tool" | "campaign" | "technique" | "tactic" | "mitigation";
            /**
             * Last Seen
             * @default null
             */
            last_seen: string | null;
            /**
             * Modified At
             * Format: date-time
             */
            modified_at: string;
            /** Name */
            name: string;
            /**
             * Related Count
             * @default null
             */
            related_count: number | null;
            /** Source */
            source: string;
            /**
             * Status
             * @default active
             * @enum {string}
             */
            status: "active" | "revoked" | "deprecated";
            /**
             * Summary
             * @default
             */
            summary: string;
            /**
             * Technique Count
             * @default null
             */
            technique_count: number | null;
        };
        /** EntityList */
        EntityList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["EntityItem"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /** EntityView */
        EntityView: {
            /** Allowed Actions */
            allowed_actions: string[];
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Attributes */
            attributes: {
                [key: string]: unknown;
            };
            /** Evidence */
            evidence: components["schemas"]["novrsoc_contracts__v1__cti__EvidenceView"][];
            /**
             * Freshness
             * @enum {string}
             */
            freshness: "fresh" | "stale" | "unknown";
            /** Id */
            id: string;
            /** Label */
            label: string;
            /** Relationships */
            relationships: {
                [key: string]: unknown;
            }[];
            /**
             * Type
             * @constant
             */
            type: "cve";
        };
        /** ErrorDetail */
        ErrorDetail: {
            /**
             * Code
             * @description Stable machine-readable code, e.g. forbidden, validation_error
             */
            code: string;
            /**
             * Details
             * @default null
             */
            details: unknown | null;
            /** Message */
            message: string;
            /** Request Id */
            request_id: string;
        };
        /** ErrorResponse */
        ErrorResponse: {
            error: components["schemas"]["ErrorDetail"];
        };
        /** EscalationResult */
        EscalationResult: {
            /** Checked */
            checked: number;
            /** Escalated */
            escalated: number;
            /** Notified */
            notified: number;
        };
        /** EventImportRequest */
        EventImportRequest: {
            /**
             * Events
             * @description Allowlisted fields only: event_id, asset_ref, timestamp, indicator
             */
            events: {
                [key: string]: unknown;
            }[];
            /** External Batch Id */
            external_batch_id: string;
        };
        /**
         * EvidenceItem
         * @description One piece of evidence the model may cite. Built server-side from the active organisation only.
         */
        EvidenceItem: {
            /**
             * Citation Id
             * @description Evidence key within one bundle
             */
            citation_id: string;
            /** Excerpt */
            excerpt: string;
            /**
             * Observed At
             * @default null
             */
            observed_at: string | null;
            /**
             * Redacted
             * @description True when secrets/PII were removed before inclusion
             * @default false
             */
            redacted: boolean;
            ref: components["schemas"]["ResourceRef"];
        };
        /**
         * ExecutionMode
         * @enum {string}
         */
        ExecutionMode: "dry_run" | "live";
        /** ExecutionOutcome */
        ExecutionOutcome: {
            /** Attempt */
            attempt: number;
            /**
             * Finished At
             * Format: date-time
             */
            finished_at: string;
            /** Message */
            message: string;
            mode: components["schemas"]["ExecutionMode"];
            /**
             * Next Attempt At
             * @default null
             */
            next_attempt_at: string | null;
            /**
             * Ownership Rechecked
             * @description Target re-verified as belonging to the organisation at execution time
             */
            ownership_rechecked: boolean;
            /**
             * Retryable
             * @default false
             */
            retryable: boolean;
            /**
             * Run Id
             * Format: uuid
             */
            run_id: string;
            status: components["schemas"]["OutcomeStatus"];
            /** Step Key */
            step_key: string;
        };
        /**
         * ExecutionReceipt
         * @description The Server 1 bridge's signed answer, verified by the engine before it is stored.
         */
        ExecutionReceipt: {
            /** Adapter */
            adapter: string;
            /**
             * Command
             * @default null
             */
            command: string | null;
            /**
             * Executed At
             * Format: date-time
             */
            executed_at: string;
            /** Reason */
            reason: string;
            /**
             * Replayed
             * @default false
             */
            replayed: boolean;
            /**
             * Request Id
             * Format: uuid
             */
            request_id: string;
            /**
             * Status
             * @enum {string}
             */
            status: "executed" | "dry_run" | "rejected" | "failed";
        };
        /** ExecutiveOverview */
        ExecutiveOverview: {
            /**
             * Assets By Criticality
             * @default {}
             */
            assets_by_criticality: {
                [key: string]: number;
            };
            /**
             * Findings By Severity
             * @default {}
             */
            findings_by_severity: {
                [key: string]: number;
            };
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Incident Trend */
            incident_trend: components["schemas"]["TrendPoint"][];
            /** Kpis */
            kpis: components["schemas"]["Measure"][];
            /** Measures */
            measures: components["schemas"]["Measure"][];
            /** Organization */
            organization: string;
            /** Priorities */
            priorities: components["schemas"]["Priority"][];
            /**
             * Remediation By State
             * @default {}
             */
            remediation_by_state: {
                [key: string]: number;
            };
            score: components["schemas"]["PostureScore"];
            /**
             * Sources
             * @default []
             */
            sources: components["schemas"]["ConnectorState"][];
            /** Vulnerability Trend */
            vulnerability_trend: components["schemas"]["TrendPoint"][];
        };
        /**
         * Exposure
         * @enum {string}
         */
        Exposure: "internal" | "dmz" | "internet" | "unknown";
        /** ExternalReference */
        ExternalReference: {
            /**
             * External Id
             * @default
             */
            external_id: string;
            /** Source Name */
            source_name: string;
            /**
             * Url
             * @default
             */
            url: string;
        };
        /** FeedHealthItem */
        FeedHealthItem: {
            /**
             * Accepted
             * @default 0
             */
            accepted: number;
            /**
             * Consecutive Failures
             * @default 0
             */
            consecutive_failures: number;
            /** Enabled */
            enabled: boolean;
            /** Key */
            key: string;
            /**
             * Last Attempt At
             * @default null
             */
            last_attempt_at: string | null;
            /**
             * Last Error
             * @default
             */
            last_error: string;
            /**
             * Last Error Code
             * @default null
             */
            last_error_code: string | null;
            /**
             * Last Success At
             * @default null
             */
            last_success_at: string | null;
            /**
             * Last Upstream Change At
             * @default null
             */
            last_upstream_change_at: string | null;
            /**
             * Next Run At
             * @default null
             */
            next_run_at: string | null;
            /**
             * Rejected
             * @default 0
             */
            rejected: number;
            /**
             * State
             * @enum {string}
             */
            state: "healthy" | "stale" | "failed" | "disabled" | "gated";
            /** Title */
            title: string;
            /**
             * Updated
             * @default 0
             */
            updated: number;
        };
        /** FeedHealthList */
        FeedHealthList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["FeedHealthItem"][];
        };
        /** FeedRun */
        FeedRun: {
            /** Collection */
            collection: string;
            /**
             * Error Code
             * @default null
             */
            error_code: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Indicators Imported */
            indicators_imported: number;
            /** Objects Received */
            objects_received: number;
            /** Objects Stored */
            objects_stored: number;
            /**
             * Outcome
             * @default succeeded
             * @enum {string}
             */
            outcome: "succeeded" | "failed" | "refused";
            /**
             * Received At
             * Format: date-time
             */
            received_at: string;
            /** Rejected */
            rejected: number;
            /** Source */
            source: string;
        };
        /** FeedRunList */
        FeedRunList: {
            /** Items */
            items: components["schemas"]["FeedRun"][];
        };
        /**
         * FeedSourceStatus
         * @description What this organization has actually RECEIVED from one source. The API sees deliveries only: a feeder that fails
         *     before delivering leaves no record here (its failures are in the feeder's own log on its host). So `state` is
         *     `receiving` (delivered within 24 h), `stale` (delivered, but not within 24 h) or `never` (indicators exist from
         *     another route, such as a manual upload, but no feed run was recorded). It is never `failed` or `healthy`.
         */
        FeedSourceStatus: {
            /**
             * Indicators Active
             * @description Not past valid_until
             */
            indicators_active: number;
            /** Indicators Imported 7D */
            indicators_imported_7d: number;
            /** Indicators Total */
            indicators_total: number;
            /**
             * Last Collection
             * @default
             */
            last_collection: string;
            /**
             * Last Delivery At
             * @default null
             */
            last_delivery_at: string | null;
            /**
             * Last Indicator Imported At
             * @default null
             */
            last_indicator_imported_at: string | null;
            /**
             * Last Run Id
             * @default null
             */
            last_run_id: string | null;
            /** Objects Received 7D */
            objects_received_7d: number;
            /** Objects Stored 7D */
            objects_stored_7d: number;
            /** Rejected 7D */
            rejected_7d: number;
            /** Runs 7D */
            runs_7d: number;
            /** Source */
            source: string;
            /**
             * State
             * @enum {string}
             */
            state: "receiving" | "stale" | "never";
            /**
             * Tlp Counts
             * @default {}
             */
            tlp_counts: {
                [key: string]: number;
            };
        };
        /** FeedStatus */
        FeedStatus: {
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /**
             * Note
             * @default Status is built from deliveries this organization received. The API cannot see a feeder that is disabled, unconfigured or failing before delivery; check the feeder log on its host for that.
             */
            note: string;
            /**
             * Organization Scope
             * @default active_organization
             * @constant
             */
            organization_scope: "active_organization";
            /** Sources */
            sources: components["schemas"]["FeedSourceStatus"][];
        };
        /**
         * FeederRunReport
         * @description The edge feeder's report of an attempt that did not deliver (the API cannot observe it otherwise).
         */
        FeederRunReport: {
            /**
             * Collection
             * @default
             */
            collection: string;
            /**
             * Error
             * @default
             */
            error: string;
            /** Error Code */
            error_code: string;
            /**
             * Outcome
             * @default failed
             * @constant
             */
            outcome: "failed";
            /** Source */
            source: string;
        };
        /** FeederSourceList */
        FeederSourceList: {
            /** Items */
            items: components["schemas"]["FeederSourceState"][];
        };
        /** FeederSourceState */
        FeederSourceState: {
            /** Enabled */
            enabled: boolean;
            /** Name */
            name: string;
            /** Poll Interval Minutes */
            poll_interval_minutes: number;
            /** Retry Requested */
            retry_requested: boolean;
        };
        /** Finding */
        Finding: {
            /**
             * Asset Id
             * Format: uuid
             */
            asset_id: string;
            /**
             * Cves
             * @default []
             */
            cves: string[];
            /**
             * Fingerprint
             * @description Stable per asset + check
             */
            fingerprint: string;
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            risk: components["schemas"]["RiskScore"];
            severity: components["schemas"]["Severity"];
            status: components["schemas"]["FindingStatus"];
            /** Title */
            title: string;
        };
        /** FindingCveIntel */
        FindingCveIntel: {
            /**
             * Captured At
             * Format: date-time
             */
            captured_at: string;
            /** Cve Id */
            cve_id: string;
            /**
             * Cvss V3
             * @default null
             */
            cvss_v3: number | null;
            /**
             * Description
             * @default
             */
            description: string;
            /**
             * Epss
             * @default null
             */
            epss: number | null;
            /**
             * Epss Date
             * @default null
             */
            epss_date: string | null;
            /**
             * Epss Percentile
             * @description FIRST EPSS percentile (EPSS is not a risk score)
             * @default null
             */
            epss_percentile: number | null;
            /**
             * Kev
             * @default false
             */
            kev: boolean;
            /**
             * Kev Due Date
             * @description CISA KEV due date
             * @default null
             */
            kev_due_date: string | null;
            /**
             * Kev Required Action
             * @default null
             */
            kev_required_action: string | null;
            /** Source */
            source: string;
        };
        /** FindingExplanationRequest */
        FindingExplanationRequest: {
            /**
             * Finding Id
             * Format: uuid
             */
            finding_id: string;
        };
        /** FindingList */
        FindingList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["FindingView"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /**
             * Sources Connected
             * @description False until an authorised finding source has delivered at least one result (the page then shows Connect a source)
             */
            sources_connected: boolean;
            /** Total */
            total: number;
        };
        /**
         * FindingStatus
         * @enum {string}
         */
        FindingStatus: "open" | "acknowledged" | "in_progress" | "fixed_pending_verification" | "verified" | "reopened" | "risk_accepted" | "false_positive";
        /** FindingTransition */
        FindingTransition: {
            /**
             * Finding Id
             * Format: uuid
             */
            finding_id: string;
            /** Reason */
            reason: string;
            to_status: components["schemas"]["FindingStatus"];
        };
        /** FindingUpdate */
        FindingUpdate: {
            /**
             * Accepted Until
             * @default null
             */
            accepted_until: string | null;
            /**
             * Due At
             * @default null
             */
            due_at: string | null;
            /**
             * Owner Label
             * @default null
             */
            owner_label: string | null;
            /**
             * Reason
             * @default
             */
            reason: string;
            /**
             * Status
             * @default null
             */
            status: ("open" | "triage" | "in_progress" | "pending_verification" | "resolved" | "false_positive" | "accepted_risk") | null;
            /**
             * Verification Ref
             * @default
             */
            verification_ref: string;
        };
        /** FindingView */
        FindingView: {
            /**
             * Accepted Until
             * @default null
             */
            accepted_until: string | null;
            /**
             * Asset Id
             * @default null
             */
            asset_id: string | null;
            /** Asset Ref */
            asset_ref: string;
            /**
             * Confidence
             * @enum {string}
             */
            confidence: "confirmed" | "candidate";
            /** Cve Id */
            cve_id: string;
            /**
             * Due At
             * @default null
             */
            due_at: string | null;
            /** Evidence Sources */
            evidence_sources: string[];
            /**
             * First Observed At
             * Format: date-time
             */
            first_observed_at: string;
            /** Id */
            id: string;
            /** Kev */
            kev: boolean;
            /**
             * Last Observed At
             * Format: date-time
             */
            last_observed_at: string;
            /**
             * Owner Label
             * @default
             */
            owner_label: string;
            /**
             * Priority
             * @enum {string}
             */
            priority: "P1" | "P2" | "P3" | "review";
            /**
             * Priority Rule
             * @description The rule that fired; shown beside every priority badge
             */
            priority_rule: string;
            /**
             * Reason
             * @default
             */
            reason: string;
            /** Revision */
            revision: number;
            /**
             * Severity
             * @enum {string}
             */
            severity: "unscored" | "none" | "low" | "medium" | "high" | "critical";
            /**
             * Status
             * @enum {string}
             */
            status: "open" | "triage" | "in_progress" | "pending_verification" | "resolved" | "false_positive" | "accepted_risk";
            /**
             * Verification Ref
             * @default
             */
            verification_ref: string;
        };
        /** FixReport */
        FixReport: {
            /** Note */
            note: string;
        };
        /**
         * GatewayKey
         * @description Stored view; never contains the secret.
         */
        GatewayKey: {
            /** Allowed Models */
            allowed_models: string[];
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Created By
             * Format: uuid
             */
            created_by: string;
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /**
             * Key Id
             * Format: uuid
             */
            key_id: string;
            lane: components["schemas"]["Lane"];
            /**
             * Last Used At
             * @default null
             */
            last_used_at: string | null;
            /** Name */
            name: string;
            /**
             * Org Id
             * @description Required for security_analysis keys; null for general keys
             */
            org_id: string | null;
            /** Prefix */
            prefix: string;
            quota: components["schemas"]["Quota"];
            /**
             * Revoked At
             * @default null
             */
            revoked_at: string | null;
        };
        /**
         * GatewayKeyCreate
         * @description Manager action (ai_gateway:manage). The organisation is the ACTIVE organisation for analysis keys.
         */
        GatewayKeyCreate: {
            /** Allowed Models */
            allowed_models: string[];
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /** Name */
            name: string;
            /** Purpose */
            purpose: string;
            quota: components["schemas"]["Quota"];
            /** Scopes */
            scopes: components["schemas"]["KeyScope"][];
        };
        /** GatewayKeyIssued */
        GatewayKeyIssued: {
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /**
             * Key
             * @description Shown ONCE. Only its SHA-256 is stored
             */
            key: string;
            /**
             * Key Id
             * Format: uuid
             */
            key_id: string;
        };
        /** GatewayKeyRevoke */
        GatewayKeyRevoke: {
            /**
             * Key Id
             * Format: uuid
             */
            key_id: string;
            /** Reason */
            reason: string;
        };
        /**
         * GatewayVerdict
         * @description Mail gateway -> API, authenticated by the gateway's service identity (replaces the shared EMAIL_PROXY_TOKEN).
         */
        GatewayVerdict: {
            /** Message Id */
            message_id: string;
            /**
             * Reasons
             * @default []
             */
            reasons: string[];
            /**
             * Received At
             * Format: date-time
             */
            received_at: string;
            /** Recipient Domain */
            recipient_domain: string;
            /**
             * Verdict
             * @enum {string}
             */
            verdict: "deliver" | "quarantine" | "reject";
            /**
             * Verdict Id
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            verdict_id: string;
        };
        /**
         * GeneralInferenceRequest
         * @description Lane `general`. No tenant identifiers or context; the gateway does not enrich it.
         */
        GeneralInferenceRequest: {
            /**
             * Max Tokens
             * @default 512
             */
            max_tokens: number;
            /** Messages */
            messages: components["schemas"]["ChatTurn"][];
            /** Model */
            model: string;
            /**
             * Temperature
             * @default 0.2
             */
            temperature: number;
        };
        /** GeneralInferenceResponse */
        GeneralInferenceResponse: {
            /** Completion Tokens */
            completion_tokens: number;
            /** Latency Ms */
            latency_ms: number;
            /** Model */
            model: string;
            /** Prompt Tokens */
            prompt_tokens: number;
            /** Request Id */
            request_id: string;
            /** Text */
            text: string;
        };
        /** GroupMapping */
        GroupMapping: {
            /**
             * Broad
             * @description A broad group (Wazuh's `default`): shown with a warning
             * @default false
             */
            broad: boolean;
            /**
             * Collection
             * @description A collection group (NOVRSOC_WAZUH_COLLECTION_GROUPS): this mapping is IGNORED for attribution; it never makes the organization an agent's owner
             * @default false
             */
            collection: boolean;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Group Name */
            group_name: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
        };
        /** GroupMappingCreate */
        GroupMappingCreate: {
            /**
             * Acknowledge Broad Group
             * @description Required for a broad group (Wazuh's `default`): every agent belongs to it until it is reassigned, so mapping it attributes every agent that is in no other mapped group to this organization
             * @default false
             */
            acknowledge_broad_group: boolean;
            /** Group Name */
            group_name: string;
        };
        /** GroupMappingList */
        GroupMappingList: {
            /** Items */
            items: components["schemas"]["GroupMapping"][];
        };
        /** HandoverAcknowledge */
        HandoverAcknowledge: {
            /**
             * Note
             * @default
             */
            note: string;
        };
        /** HandoverAlert */
        HandoverAlert: {
            /**
             * Assignee Label
             * @default null
             */
            assignee_label: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Observed At
             * Format: date-time
             */
            observed_at: string;
            /** Rule Description */
            rule_description: string;
            /** Severity */
            severity: string;
            /** Status */
            status: string;
        };
        /** HandoverApproval */
        HandoverApproval: {
            /** Action */
            action: string;
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Requested By */
            requested_by: string;
            /** Target */
            target: string;
        };
        /** HandoverCase */
        HandoverCase: {
            /**
             * Assignee Label
             * @default null
             */
            assignee_label: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Reference */
            reference: string;
            /** Severity */
            severity: string;
            /** Status */
            status: string;
            /** Title */
            title: string;
        };
        /** HandoverCreate */
        HandoverCreate: {
            /**
             * Incoming User Id
             * @default null
             */
            incoming_user_id: string | null;
            /**
             * Shift End
             * Format: date-time
             */
            shift_end: string;
            /**
             * Shift Start
             * Format: date-time
             */
            shift_start: string;
            /** Summary */
            summary: string;
            /**
             * Watch Items
             * @default []
             */
            watch_items: string[];
        };
        /** HandoverDraft */
        HandoverDraft: {
            /** Recipients */
            recipients: components["schemas"]["UserRef"][];
            snapshot: components["schemas"]["HandoverSnapshot"];
        };
        /** HandoverList */
        HandoverList: {
            /** Items */
            items: components["schemas"]["HandoverView"][];
        };
        /** HandoverSnapshot */
        HandoverSnapshot: {
            /**
             * Cases
             * @default []
             */
            cases: components["schemas"]["HandoverCase"][];
            /**
             * My Assignments
             * @default 0
             */
            my_assignments: number;
            /** Open Cases */
            open_cases: number;
            /**
             * Pending Approvals
             * @default []
             */
            pending_approvals: components["schemas"]["HandoverApproval"][];
            /**
             * Sla At Risk
             * @default []
             */
            sla_at_risk: components["schemas"]["CaseSlaView"][];
            /**
             * Sla Breached
             * @default 0
             */
            sla_breached: number;
            /**
             * Taken At
             * Format: date-time
             */
            taken_at: string;
            /**
             * Top Alerts
             * @default []
             */
            top_alerts: components["schemas"]["HandoverAlert"][];
            /** Unassigned Critical Alerts */
            unassigned_critical_alerts: number;
            /** Unresolved Alerts */
            unresolved_alerts: number;
        };
        /** HandoverView */
        HandoverView: {
            /**
             * Acknowledged At
             * @default null
             */
            acknowledged_at: string | null;
            /** @default null */
            acknowledged_by: components["schemas"]["ActorRef"] | null;
            /**
             * Acknowledgement Note
             * @default
             */
            acknowledgement_note: string;
            author: components["schemas"]["ActorRef"];
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Incoming Label
             * @default null
             */
            incoming_label: string | null;
            /**
             * Incoming User Id
             * @default null
             */
            incoming_user_id: string | null;
            /**
             * Shift End
             * Format: date-time
             */
            shift_end: string;
            /**
             * Shift Start
             * Format: date-time
             */
            shift_start: string;
            snapshot: components["schemas"]["HandoverSnapshot"];
            /**
             * Status
             * @enum {string}
             */
            status: "submitted" | "acknowledged";
            /** Summary */
            summary: string;
            /** Watch Items */
            watch_items: string[];
        };
        /** HealthResponse */
        HealthResponse: {
            /** Service */
            service: string;
            /**
             * Status
             * @constant
             */
            status: "ok";
            /** Version */
            version: string;
        };
        /**
         * HealthState
         * @enum {string}
         */
        HealthState: "ok" | "degraded" | "failing" | "unconfigured";
        /** HeartbeatAck */
        HeartbeatAck: {
            /** Latest Config Version */
            latest_config_version: number;
            /**
             * Revoked
             * @default false
             * @constant
             */
            revoked: false;
            /**
             * Rotate Credential By
             * @default null
             */
            rotate_credential_by: string | null;
            /**
             * Server Time
             * Format: date-time
             */
            server_time: string;
        };
        /** HostDetail */
        HostDetail: {
            /** Events */
            events: components["schemas"]["HostEventView"][];
            /** Findings */
            findings: components["schemas"]["HostFinding"][];
            host: components["schemas"]["HostView"];
            /** Services */
            services: components["schemas"]["ServiceView"][];
        };
        /** HostEventView */
        HostEventView: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Kind */
            kind: string;
            /**
             * Run Id
             * @default null
             */
            run_id: string | null;
        };
        /** HostFinding */
        HostFinding: {
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            /**
             * Port
             * @default null
             */
            port: number | null;
            /**
             * Severity
             * @enum {string}
             */
            severity: "critical" | "high" | "medium" | "low" | "info";
            /** Status */
            status: string;
            /** Title */
            title: string;
        };
        /** HostList */
        HostList: {
            /** Items */
            items: components["schemas"]["HostView"][];
            /** Total */
            total: number;
        };
        /** HostSelection */
        HostSelection: {
            /** Host Ids */
            host_ids: string[];
        };
        /** HostView */
        HostView: {
            /** Address */
            address: string;
            /**
             * Asset Id
             * @description The inventory asset this host was added to
             * @default null
             */
            asset_id: string | null;
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /**
             * Hostname
             * @default
             */
            hostname: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Scan At
             * @default null
             */
            last_scan_at: string | null;
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            /**
             * Mac Address
             * @default null
             */
            mac_address: string | null;
            /**
             * Network Id
             * Format: uuid
             */
            network_id: string;
            /**
             * Open Findings
             * @default 0
             */
            open_findings: number;
            /**
             * Os Confidence
             * @default none
             * @enum {string}
             */
            os_confidence: "none" | "low" | "medium" | "high";
            /**
             * Os Guess
             * @default
             */
            os_guess: string;
            /**
             * Scan State
             * @description The latest vulnerability assessment of the host's asset; discovered = none yet
             * @default discovered
             * @enum {string}
             */
            scan_state: "discovered" | "queued" | "scanning" | "completed" | "failed" | "cancelled";
            /**
             * Services Open
             * @default 0
             */
            services_open: number;
            /**
             * Status
             * @enum {string}
             */
            status: "up" | "not_seen";
        };
        /**
         * HumanLayer
         * @description What a client reader needs: what it is, why it matters here, what to do. Built only from stored evidence.
         */
        HumanLayer: {
            /** Affected */
            affected: string;
            /** Headline */
            headline: string;
            /** Urgency */
            urgency: string;
            /** What To Do */
            what_to_do: string;
            /** Why It Matters */
            why_it_matters: string;
        };
        /** HumanReview */
        HumanReview: {
            /**
             * Decision
             * @enum {string}
             */
            decision: "accept" | "accept_with_edits" | "reject";
            /**
             * Note
             * @default
             */
            note: string;
            /**
             * Reviewed At
             * Format: date-time
             */
            reviewed_at: string;
            reviewer: components["schemas"]["ActorRef"];
        };
        /** ImportRequest */
        ImportRequest: {
            /**
             * Connector
             * @default csv
             * @constant
             */
            connector: "csv";
            /**
             * Content
             * @description The private CSV: asset_ref, finding_ref, cve_id, observed_at, status
             */
            content: string;
            /** External Batch Id */
            external_batch_id: string;
            /**
             * Preview
             * @description Validate the whole file and return the rejected rows without importing
             * @default false
             */
            preview: boolean;
            /**
             * Skip Invalid
             * @default false
             */
            skip_invalid: boolean;
        };
        /** ImportResult */
        ImportResult: {
            /** Accepted */
            accepted: number;
            /**
             * Job Id
             * @default null
             */
            job_id: string | null;
            /** Rejected */
            rejected: number;
            /** Rejected Rows */
            rejected_rows?: components["schemas"]["RejectedRow"][];
            /**
             * Replayed
             * @default false
             */
            replayed: boolean;
            /**
             * Status
             * @enum {string}
             */
            status: "preview" | "queued" | "running" | "complete" | "failed";
        };
        /** Indicator */
        Indicator: {
            /** Confidence */
            confidence: number;
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /** Source */
            source: string;
            tlp: components["schemas"]["Tlp"];
            type: components["schemas"]["IndicatorType"];
            /** Value */
            value: string;
        };
        /** IndicatorContext */
        IndicatorContext: {
            /** @default null */
            country: components["schemas"]["CountryEstimate"] | null;
            indicator: components["schemas"]["IndicatorRecord"];
            /** Ip Observations */
            ip_observations?: components["schemas"]["IpObservation"][];
            /** Related */
            related: components["schemas"]["RelatedObject"][];
        };
        /**
         * IndicatorImport
         * @description Either plain indicators or a STIX 2.1 bundle (only `indicator` objects with a single-comparison pattern on a
         *     supported observable are accepted; anything else is reported as skipped, never guessed).
         */
        IndicatorImport: {
            /**
             * Indicators
             * @default []
             */
            indicators: components["schemas"]["Indicator"][];
            /** Source */
            source: string;
            /**
             * Stix Bundle
             * @default null
             */
            stix_bundle: {
                [key: string]: unknown;
            } | null;
            /** @default amber */
            tlp: components["schemas"]["Tlp"];
        };
        /** IndicatorImportResult */
        IndicatorImportResult: {
            /** Imported */
            imported: number;
            /**
             * Skipped
             * @default []
             */
            skipped: string[];
            /** Unchanged */
            unchanged: number;
        };
        /** IndicatorItem */
        IndicatorItem: {
            /** Actors */
            actors?: string[];
            /** Categories */
            categories: string[];
            /**
             * Context
             * @description Source paths and notes. Context only; never an instruction
             */
            context?: string[];
            /**
             * First Observed
             * @default null
             */
            first_observed: string | null;
            /**
             * Freshness
             * @enum {string}
             */
            freshness: "current" | "context_only";
            /** Id */
            id: string;
            /**
             * Last Observed
             * @default null
             */
            last_observed: string | null;
            /** Sources */
            sources: string[];
            /**
             * Type
             * @enum {string}
             */
            type: "ip" | "domain" | "hash" | "url";
            /**
             * Undated
             * @default false
             */
            undated: boolean;
            /** Value */
            value: string;
        };
        /** IndicatorList */
        IndicatorList: {
            /** Items */
            items: components["schemas"]["IndicatorRecord"][];
        };
        /** IndicatorProvenance */
        IndicatorProvenance: {
            /**
             * Imported At
             * Format: date-time
             */
            imported_at: string;
            /**
             * Imported By
             * @default
             */
            imported_by: string;
            /** Source */
            source: string;
            /**
             * Source Ref
             * @description The source's own id (e.g. a STIX id or feed record)
             * @default
             */
            source_ref: string;
        };
        /** IndicatorRecord */
        IndicatorRecord: {
            /** Confidence */
            confidence: number;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Origin
             * @default feed
             * @enum {string}
             */
            origin: "feed" | "manual" | "wazuh_sighting" | "enrichment";
            provenance: components["schemas"]["IndicatorProvenance"];
            /** Stix Id */
            stix_id: string;
            tlp: components["schemas"]["Tlp"];
            type: components["schemas"]["IndicatorType"];
            /**
             * Valid From
             * Format: date-time
             */
            valid_from: string;
            /**
             * Valid Until
             * @default null
             */
            valid_until: string | null;
            /**
             * Value
             * @description Normalized value used for matching
             */
            value: string;
            /**
             * Verification
             * @default confirmed
             * @enum {string}
             */
            verification: "confirmed" | "submitted" | "rejected";
        };
        /**
         * IndicatorSubmit
         * @description An analyst's observation. It is stored UNVERIFIED: it matches alerts at a capped confidence until a manager confirms it.
         */
        IndicatorSubmit: {
            /**
             * Confidence
             * @default 40
             */
            confidence: number;
            /**
             * Note
             * @default
             */
            note: string;
            /** @default amber */
            tlp: components["schemas"]["Tlp"];
            type: components["schemas"]["IndicatorType"];
            /**
             * Valid Days
             * @default 30
             */
            valid_days: number;
            /** Value */
            value: string;
        };
        /**
         * IndicatorType
         * @enum {string}
         */
        IndicatorType: "ipv4" | "ipv6" | "domain" | "url" | "sha256" | "cve";
        /** IndicatorVerificationSet */
        IndicatorVerificationSet: {
            /** Note */
            note: string;
            /**
             * Verification
             * @enum {string}
             */
            verification: "confirmed" | "rejected";
        };
        /** InsightFeedback */
        InsightFeedback: {
            /**
             * Match Id
             * Format: uuid
             */
            match_id: string;
            /**
             * Note
             * @default
             */
            note: string;
            /**
             * Verdict
             * @enum {string}
             */
            verdict: "true_positive" | "false_positive" | "benign";
        };
        /**
         * InsightMatch
         * @description An indicator matched against THIS organisation's evidence.
         */
        InsightMatch: {
            /**
             * Id
             * Format: uuid
             */
            id: string;
            indicator: components["schemas"]["Indicator"];
            matched: components["schemas"]["ResourceRef"];
            /**
             * Matched At
             * Format: date-time
             */
            matched_at: string;
            severity: components["schemas"]["Severity"];
            /**
             * Verdict
             * @default unreviewed
             * @enum {string}
             */
            verdict: "unreviewed" | "true_positive" | "false_positive" | "benign";
        };
        /** InsightMatchList */
        InsightMatchList: {
            /** Items */
            items: components["schemas"]["InsightMatchView"][];
        };
        /** InsightMatchView */
        InsightMatchView: {
            /**
             * Alert Id
             * Format: uuid
             */
            alert_id: string;
            confidence: components["schemas"]["MatchConfidence"];
            /**
             * Id
             * Format: uuid
             */
            id: string;
            indicator: components["schemas"]["IndicatorRecord"];
            /**
             * Matched At
             * Format: date-time
             */
            matched_at: string;
            observable: components["schemas"]["Observable"];
            /**
             * Verdict
             * @enum {string}
             */
            verdict: "unreviewed" | "true_positive" | "false_positive" | "benign";
        };
        /** InstallerCommand */
        InstallerCommand: {
            /** Agent Version */
            agent_version: string;
            /**
             * Command
             * @description Downloads the organization's Wazuh agent installer and runs it; carries no password
             */
            command: string;
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /** Max Endpoints */
            max_endpoints: number;
            /**
             * Notes
             * @default []
             */
            notes: string[];
            /**
             * Os
             * @enum {string}
             */
            os: "windows" | "linux" | "macos";
            /** Run As */
            run_as: string;
            /**
             * Ticket Id
             * Format: uuid
             */
            ticket_id: string;
        };
        /** InstallerRequest */
        InstallerRequest: {
            /**
             * Endpoints
             * @description How many endpoints this command may enroll
             * @default 10
             */
            endpoints: number;
            /**
             * Os
             * @enum {string}
             */
            os: "windows" | "linux" | "macos";
        };
        /** IntegrationItem */
        IntegrationItem: {
            /**
             * Auth State
             * @default
             */
            auth_state: string;
            /**
             * Can Disconnect
             * @default false
             */
            can_disconnect: boolean;
            /**
             * Can Test
             * @default false
             */
            can_test: boolean;
            /**
             * Configuration
             * @default
             */
            configuration: string;
            /**
             * Data Received
             * @default 0
             */
            data_received: number;
            /**
             * Error
             * @default
             */
            error: string;
            /** Id */
            id: string;
            /**
             * Last Success At
             * @default null
             */
            last_success_at: string | null;
            /** Name */
            name: string;
            /** Organization */
            organization: string;
            /** Provider */
            provider: string;
            /**
             * Status
             * @enum {string}
             */
            status: "connected" | "pending" | "error" | "disconnected" | "not_supported" | "unconfigured" | "stale";
            /**
             * Type
             * @enum {string}
             */
            type: "agent" | "syslog" | "api";
        };
        /** IntegrationList */
        IntegrationList: {
            /** Items */
            items: components["schemas"]["IntegrationItem"][];
            /** Providers */
            providers: components["schemas"]["IntegrationProvider"][];
        };
        /** IntegrationProvider */
        IntegrationProvider: {
            /** Detail */
            detail: string;
            /** Implemented */
            implemented: boolean;
            /** Label */
            label: string;
            /** Provider */
            provider: string;
            /**
             * Setup
             * @default []
             */
            setup: string[];
            /**
             * Type
             * @enum {string}
             */
            type: "agent" | "syslog" | "api";
        };
        /** IntelAnalytics */
        IntelAnalytics: {
            /**
             * Bucket
             * @enum {string}
             */
            bucket: "day" | "week";
            /** By Confidence */
            by_confidence: {
                [key: string]: number;
            };
            /** By Observable */
            by_observable: {
                [key: string]: number;
            };
            /** By Verdict */
            by_verdict: {
                [key: string]: number;
            };
            /** Days */
            days: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Matches */
            matches: number;
            /**
             * Notes
             * @default []
             */
            notes: string[];
            /** Trend */
            trend: components["schemas"]["TrendBucket"][];
        };
        /** InvestigationAssistRequest */
        InvestigationAssistRequest: {
            /**
             * Case Id
             * Format: uuid
             */
            case_id: string;
            /** Question */
            question: string;
        };
        /** InvestigationLookup */
        InvestigationLookup: {
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * Event Id
             * Format: uuid
             */
            event_id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "phishing_domain" | "dmarc_source" | "shared_url_domain";
            /**
             * Outcome
             * @enum {string}
             */
            outcome: "confirmed" | "no_result" | "timeout" | "unavailable";
            /** Subject */
            subject: string;
        };
        /**
         * InvestigationMessage
         * @description One stored message: each recipient keeps their own evidence, alert and case link.
         */
        InvestigationMessage: {
            /** Action */
            action: string;
            /**
             * Alert Id
             * @default null
             */
            alert_id: string | null;
            /**
             * Case Id
             * @default null
             */
            case_id: string | null;
            /**
             * Event Id
             * Format: uuid
             */
            event_id: string;
            /**
             * Received At
             * Format: date-time
             */
            received_at: string;
            /** Recipient */
            recipient: string;
            /** Risk */
            risk: string;
            /** Sender */
            sender: string;
            /** Subject */
            subject: string;
        };
        /** InvestigationProviderState */
        InvestigationProviderState: {
            /**
             * Last Error
             * @default
             */
            last_error: string;
            /**
             * Last Success At
             * @default null
             */
            last_success_at: string | null;
            /** Provider */
            provider: string;
            /** Status */
            status: string;
        };
        /** InvestigationStatusSet */
        InvestigationStatusSet: {
            /**
             * Note
             * @default
             */
            note: string;
            /**
             * Status
             * @enum {string}
             */
            status: "open" | "confirmed" | "dismissed" | "closed";
        };
        /** InvestigationTimelineEntry */
        InvestigationTimelineEntry: {
            /** Actor */
            actor: string;
            /**
             * Detail
             * @default {}
             */
            detail: {
                [key: string]: unknown;
            };
            /**
             * Kind
             * @enum {string}
             */
            kind: "opened" | "message_added" | "case_linked" | "status_changed" | "note";
            /**
             * Occurred At
             * Format: date-time
             */
            occurred_at: string;
        };
        /** InvitationAccept */
        InvitationAccept: {
            /** Display Name */
            display_name: string;
            /** Password */
            password: string;
            /** Token */
            token: string;
        };
        /** InvitationAccepted */
        InvitationAccepted: {
            /** Email */
            email: string;
            /** Sign In Url */
            sign_in_url: string;
        };
        /** InvitationCreate */
        InvitationCreate: {
            /** Email */
            email: string;
            /**
             * Role
             * @default client_admin
             * @enum {string}
             */
            role: "soc_manager" | "analyst" | "executive" | "portal_user" | "client_admin";
            /**
             * Send Email
             * @description Also email the one-time link through Brevo (when configured)
             * @default false
             */
            send_email: boolean;
        };
        /** InvitationCreated */
        InvitationCreated: {
            /**
             * Delivery
             * @description Email delivery of the link: sent, not configured, failed (...)
             * @default not requested
             */
            delivery: string;
            invitation: components["schemas"]["InvitationView"];
            /**
             * Link
             * @description Shown ONCE: only its SHA-256 is stored. The token is in the URL fragment, never sent to a server log
             */
            link: string;
        };
        /** InvitationList */
        InvitationList: {
            /** Items */
            items: components["schemas"]["InvitationView"][];
        };
        /** InvitationPreview */
        InvitationPreview: {
            /**
             * Email
             * @default null
             */
            email: string | null;
            /**
             * Expires At
             * @default null
             */
            expires_at: string | null;
            /**
             * Organization
             * @default null
             */
            organization: string | null;
            /**
             * Role
             * @default null
             */
            role: ("soc_manager" | "analyst" | "executive" | "portal_user" | "client_admin") | null;
            /**
             * State
             * @enum {string}
             */
            state: "open" | "accepted" | "revoked" | "expired" | "organization_inactive";
        };
        /** InvitationToken */
        InvitationToken: {
            /** Token */
            token: string;
        };
        /** InvitationView */
        InvitationView: {
            /**
             * Accepted At
             * @default null
             */
            accepted_at: string | null;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Email */
            email: string;
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Invited Label */
            invited_label: string;
            /**
             * Role
             * @enum {string}
             */
            role: "soc_manager" | "analyst" | "executive" | "portal_user" | "client_admin";
            /**
             * State
             * @enum {string}
             */
            state: "open" | "accepted" | "revoked" | "expired";
        };
        /**
         * IpObservation
         * @description One stored public-registry or geolocation record for an IP indicator (the newest per provider).
         *     The API only READS these; they are written by an analyst-run, per-organization-approved lookup (see CTI_PLATFORM.md).
         */
        IpObservation: {
            /**
             * Captured At
             * Format: date-time
             */
            captured_at: string;
            /** Fields */
            fields: {
                [key: string]: string;
            };
            /**
             * Provider
             * @enum {string}
             */
            provider: "ipregistry" | "afrinic" | "ripestat";
        };
        /**
         * JobRun
         * @description One unit of scheduled or queued work. Unique (job_type, idempotency_key): a repeat is a no-op.
         */
        JobRun: {
            /**
             * Attempt
             * @default 1
             */
            attempt: number;
            /**
             * Failure
             * @default null
             */
            failure: ("retryable" | "permanent") | null;
            /**
             * Failure Reason
             * @default
             */
            failure_reason: string;
            /**
             * Finished At
             * @default null
             */
            finished_at: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Idempotency Key
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            idempotency_key: string;
            /** Job Type */
            job_type: string;
            /**
             * Max Attempts
             * @default 3
             */
            max_attempts: number;
            /**
             * Next Attempt At
             * @default null
             */
            next_attempt_at: string | null;
            /**
             * Org Id
             * @description Set for tenant work; null only for platform-wide jobs
             */
            org_id: string | null;
            /**
             * Queued At
             * Format: date-time
             */
            queued_at: string;
            /**
             * Started At
             * @default null
             */
            started_at: string | null;
            state: components["schemas"]["JobState"];
        };
        /**
         * JobState
         * @enum {string}
         */
        JobState: "queued" | "running" | "succeeded" | "failed" | "cancelled";
        /** KevItem */
        KevItem: {
            /** Cve Id */
            cve_id: string;
            /** Kev */
            kev: boolean;
            /**
             * Kev Action
             * @default
             */
            kev_action: string;
            /**
             * Kev Added
             * @default null
             */
            kev_added: string | null;
            /**
             * Kev Due
             * @default null
             */
            kev_due: string | null;
            /**
             * Kev Due Label
             * @default External deadline (CISA). Not an internal target.
             */
            kev_due_label: string;
            /**
             * Matching Assets
             * @description Null until an authorised customer finding source is connected
             * @default null
             */
            matching_assets: number | null;
            /**
             * Modified At
             * @default null
             */
            modified_at: string | null;
            /**
             * Published At
             * @default null
             */
            published_at: string | null;
            /**
             * Score
             * @default null
             */
            score: number | null;
            /**
             * Severity
             * @enum {string}
             */
            severity: "unscored" | "none" | "low" | "medium" | "high" | "critical";
            /** Sources */
            sources: string[];
            /**
             * State
             * @enum {string}
             */
            state: "published" | "rejected";
            /** Title */
            title: string;
        };
        /** KevList */
        KevList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["KevItem"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /**
         * KeyScope
         * @enum {string}
         */
        KeyScope: "inference:general" | "analysis:security";
        /**
         * LanCheckReport
         * @description The connector's own TCP connection test to the verification host it was told to use (never any other address).
         */
        LanCheckReport: {
            /**
             * Detail
             * @default
             */
            detail: string;
            /** Ok */
            ok: boolean;
            /** Port */
            port: number;
            /** Target */
            target: string;
        };
        /**
         * Lane
         * @enum {string}
         */
        Lane: "general" | "security_analysis";
        /** LanePolicy */
        LanePolicy: {
            /** Allowed Models */
            allowed_models: string[];
            lane: components["schemas"]["Lane"];
            /**
             * Max Concurrency
             * @description Shared by every caller of the lane
             */
            max_concurrency: number;
            /** Max Input Chars */
            max_input_chars: number;
            /** Max Output Tokens */
            max_output_tokens: number;
            /** Timeout Seconds */
            timeout_seconds: number;
        };
        /** LicenceItem */
        LicenceItem: {
            /** Agreement Version */
            agreement_version: string;
            /** Attribution */
            attribution: string;
            /** Display Allowed */
            display_allowed: boolean;
            /** Export Allowed */
            export_allowed: boolean;
            /** Key */
            key: string;
            /**
             * Next Review At
             * @default null
             */
            next_review_at: string | null;
            /** Permitted Fields */
            permitted_fields: string[];
            /**
             * Rights
             * @enum {string}
             */
            rights: "denied" | "permitted";
            /** Title */
            title: string;
            /** Url */
            url: string;
        };
        /** LicenceList */
        LicenceList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["LicenceItem"][];
        };
        /** LifecycleStage */
        LifecycleStage: {
            /** Count */
            count: number;
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * Key
             * @enum {string}
             */
            key: "discover" | "assess" | "validate" | "prioritize" | "remediate" | "verify" | "close";
            /** Label */
            label: string;
        };
        /** LogSourceCreate */
        LogSourceCreate: {
            /**
             * Authorization Reference
             * @description The client authorization (ticket, contract clause) for collecting this device's logs
             */
            authorization_reference: string;
            /**
             * Device Type
             * @enum {string}
             */
            device_type: "firewall" | "router" | "switch" | "linux_server" | "windows_server" | "network_appliance" | "storage" | "other";
            /**
             * Enabled
             * @default true
             */
            enabled: boolean;
            /**
             * Host
             * @description agentless: the host as configured on the Wazuh manager
             * @default
             */
            host: string;
            /**
             * Kind
             * @default syslog
             * @enum {string}
             */
            kind: "syslog" | "agentless";
            /** Name */
            name: string;
            /**
             * Network
             * @description CIDR the source sits in
             * @default null
             */
            network: string | null;
            /**
             * Notes
             * @default
             */
            notes: string;
            /**
             * Port
             * @default null
             */
            port: number | null;
            /**
             * Protocol
             * @default udp
             * @enum {string}
             */
            protocol: "udp" | "tcp" | "tls" | "ssh";
            /**
             * Site Id
             * @default null
             */
            site_id: string | null;
            /**
             * Source Ip
             * @description syslog: the sender address
             * @default null
             */
            source_ip: string | null;
            /**
             * Vendor
             * @default
             */
            vendor: string;
        };
        /** LogSourceList */
        LogSourceList: {
            /** Items */
            items: components["schemas"]["LogSourceView"][];
        };
        /** LogSourceReassign */
        LogSourceReassign: {
            /**
             * Org Id
             * Format: uuid
             * @description The organization that now owns the device
             */
            org_id: string;
            /** Reason */
            reason: string;
        };
        /** LogSourceRetire */
        LogSourceRetire: {
            /** Reason */
            reason: string;
        };
        /**
         * LogSourceUpdate
         * @description A field left out (null) is unchanged. Changing source_ip or host changes what the source matches.
         */
        LogSourceUpdate: {
            /**
             * Authorization Reference
             * @default null
             */
            authorization_reference: string | null;
            /**
             * Clear Network
             * @default false
             */
            clear_network: boolean;
            /**
             * Clear Site
             * @default false
             */
            clear_site: boolean;
            /**
             * Device Type
             * @default null
             */
            device_type: ("firewall" | "router" | "switch" | "linux_server" | "windows_server" | "network_appliance" | "storage" | "other") | null;
            /**
             * Enabled
             * @default null
             */
            enabled: boolean | null;
            /**
             * Host
             * @default null
             */
            host: string | null;
            /**
             * Name
             * @default null
             */
            name: string | null;
            /**
             * Network
             * @default null
             */
            network: string | null;
            /**
             * Notes
             * @default null
             */
            notes: string | null;
            /**
             * Port
             * @default null
             */
            port: number | null;
            /**
             * Protocol
             * @default null
             */
            protocol: ("udp" | "tcp" | "tls" | "ssh") | null;
            /**
             * Site Id
             * @default null
             */
            site_id: string | null;
            /**
             * Source Ip
             * @default null
             */
            source_ip: string | null;
            /**
             * Vendor
             * @default null
             */
            vendor: string | null;
        };
        /** LogSourceView */
        LogSourceView: {
            /** Asset Id */
            asset_id: string | null;
            /** Authorization Reference */
            authorization_reference: string;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Device Type
             * @enum {string}
             */
            device_type: "firewall" | "router" | "switch" | "linux_server" | "windows_server" | "network_appliance" | "storage" | "other";
            /** Enabled */
            enabled: boolean;
            /** Event Count */
            event_count: number;
            /** Host */
            host: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "syslog" | "agentless";
            /** Last Event At */
            last_event_at: string | null;
            /** Match Value */
            match_value: string;
            /** Name */
            name: string;
            /** Network */
            network: string | null;
            /** Notes */
            notes: string;
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
            /** Port */
            port: number | null;
            /**
             * Protocol
             * @enum {string}
             */
            protocol: "udp" | "tcp" | "tls" | "ssh";
            /**
             * Retired At
             * @default null
             */
            retired_at: string | null;
            /**
             * Retired Reason
             * @default
             */
            retired_reason: string;
            /** Site Id */
            site_id: string | null;
            /**
             * Site Name
             * @default null
             */
            site_name: string | null;
            /** Source Ip */
            source_ip: string | null;
            /**
             * Status
             * @description receiving: an event in the last hour; quiet: in the last 24 hours; silent: none for 24 hours or more; never_received; disabled; retired (reassigned or removed, kept for history)
             * @enum {string}
             */
            status: "receiving" | "quiet" | "silent" | "never_received" | "disabled" | "retired" | "pending_verification";
            /**
             * Updated At
             * Format: date-time
             */
            updated_at: string;
            /** Vendor */
            vendor: string;
            /**
             * Verified
             * @description False until a NovrSOC administrator verifies a sender the organization registered itself; until then it stays disabled and its events are quarantined
             * @default true
             */
            verified: boolean;
            /**
             * Verified At
             * @default null
             */
            verified_at: string | null;
        };
        /** LoginRequest */
        LoginRequest: {
            /** Email */
            email: string;
            /** Password */
            password: string;
        };
        /**
         * LoginResponse
         * @description A completed sign-in: the session and its CSRF token. Unchanged since v1 was frozen. An account with a second
         *     factor never receives this from /auth/login; it receives MfaChallengeResponse, and this only from /auth/mfa/verify.
         */
        LoginResponse: {
            /**
             * Csrf Token
             * @description Send back as X-CSRF-Token on POST/PUT/PATCH/DELETE (also set as a cookie)
             */
            csrf_token: string;
            session: components["schemas"]["SessionInfo"];
        };
        /** LogoUpload */
        LogoUpload: {
            /**
             * Content Type
             * @enum {string}
             */
            content_type: "image/png" | "image/jpeg" | "image/webp" | "image/svg+xml";
            /** Data Base64 */
            data_base64: string;
        };
        /** LookupRequest */
        LookupRequest: {
            /** Values */
            values: string[];
        };
        /** LookupResponse */
        LookupResponse: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["LookupResult"][];
        };
        /** LookupResult */
        LookupResult: {
            /** Categories */
            categories?: string[];
            /** Explanation */
            explanation: string;
            /** Input */
            input: string;
            /**
             * Last Observed
             * @default null
             */
            last_observed: string | null;
            /**
             * Normalized
             * @default
             */
            normalized: string;
            /** Sources */
            sources?: string[];
            /**
             * Type
             * @default null
             */
            type: ("ip" | "domain" | "hash" | "url") | null;
            /**
             * Verdict
             * @enum {string}
             */
            verdict: "listed_current" | "listed_context_only" | "unknown" | "invalid";
        };
        /**
         * MatchConfidence
         * @description How the match confidence was computed (deterministic policy, explained).
         */
        MatchConfidence: {
            /**
             * Band
             * @enum {string}
             */
            band: "low" | "medium" | "high";
            /** Reasons */
            reasons: string[];
            /** Score */
            score: number;
        };
        /** MatchRunResult */
        MatchRunResult: {
            /** Alerts Scanned */
            alerts_scanned: number;
            /** New Matches */
            new_matches: number;
            /** Observables */
            observables: number;
        };
        /** MatrixTactic */
        MatrixTactic: {
            /** Id */
            id: string;
            /** Name */
            name: string;
            /** Shortname */
            shortname: string;
            /** Techniques */
            techniques: components["schemas"]["MatrixTechnique"][];
        };
        /** MatrixTechnique */
        MatrixTechnique: {
            /** Code */
            code: string;
            /** Id */
            id: string;
            /** Name */
            name: string;
            /**
             * Status
             * @default active
             * @enum {string}
             */
            status: "active" | "deprecated" | "revoked";
            /**
             * Subtechniques
             * @default 0
             */
            subtechniques: number;
        };
        /** MatrixView */
        MatrixView: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Attribution */
            attribution?: string[];
            /**
             * Domain
             * @enum {string}
             */
            domain: "enterprise" | "mobile" | "ics";
            /**
             * Release
             * @default null
             */
            release: string | null;
            /** Tactics */
            tactics: components["schemas"]["MatrixTactic"][];
        };
        /** Measure */
        Measure: {
            /**
             * Denominator
             * @default null
             */
            denominator: number | null;
            /**
             * Evidence Href
             * @default
             */
            evidence_href: string;
            /**
             * Formula
             * @default
             */
            formula: string;
            /**
             * Higher Is Better
             * @default true
             */
            higher_is_better: boolean;
            /** Key */
            key: string;
            /** Label */
            label: string;
            /**
             * Numerator
             * @default null
             */
            numerator: number | null;
            /**
             * Reason
             * @default
             */
            reason: string;
            /**
             * State
             * @enum {string}
             */
            state: "ok" | "unavailable" | "not_permitted";
            /**
             * Unit
             * @enum {string}
             */
            unit: "percent" | "count" | "minutes" | "score";
            /**
             * Value
             * @default null
             */
            value: number | null;
            /**
             * Weight
             * @default 0
             */
            weight: number;
        };
        /** MemberCandidate */
        MemberCandidate: {
            /**
             * Display Name
             * @default
             */
            display_name: string;
            /** Email */
            email: string;
            /** Role */
            role: string;
            /**
             * User Id
             * Format: uuid
             */
            user_id: string;
        };
        /** MemberCandidateList */
        MemberCandidateList: {
            /** Items */
            items: components["schemas"]["MemberCandidate"][];
        };
        /**
         * MembershipGrant
         * @description Give an existing user of the active organization access to another organization (assignment).
         */
        MembershipGrant: {
            /**
             * Access Scope
             * @enum {string}
             */
            access_scope: "operations" | "reporting";
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
        };
        /** MembershipList */
        MembershipList: {
            /** Items */
            items: components["schemas"]["MembershipView"][];
            /**
             * User Id
             * Format: uuid
             */
            user_id: string;
        };
        /** MembershipSummary */
        MembershipSummary: {
            /**
             * Access Scope
             * @enum {string}
             */
            access_scope: "home" | "operations" | "reporting";
            org: components["schemas"]["OrgSummary"];
            /**
             * Role
             * @enum {string}
             */
            role: "super_admin" | "soc_manager" | "analyst" | "executive" | "portal_user" | "client_admin";
        };
        /** MembershipView */
        MembershipView: {
            /** Access Scope */
            access_scope: string;
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
            /** Org Name */
            org_name: string;
            /** Role */
            role: string;
        };
        /**
         * MfaChallengeResponse
         * @description Password accepted, second factor required. NO session exists yet: post the code (or a recovery code) with
         *     `mfa_challenge_token` to /api/v1/auth/mfa/verify. The token is single-use, bound to the portal it was issued at, and
         *     expires after five minutes; five wrong codes void it.
         */
        MfaChallengeResponse: {
            /**
             * Mfa Challenge Token
             * @description Single-use, short-lived challenge for /auth/mfa/verify
             */
            mfa_challenge_token: string;
            /**
             * Mfa Required
             * @default true
             * @constant
             */
            mfa_required: true;
        };
        /** MfaCodeRequest */
        MfaCodeRequest: {
            /** Code */
            code: string;
        };
        /** MfaDisableRequest */
        MfaDisableRequest: {
            /** Code */
            code: string;
            /** Password */
            password: string;
        };
        /** MfaEnrolmentStart */
        MfaEnrolmentStart: {
            /**
             * Otpauth Uri
             * @description otpauth:// URI for authenticator apps. Shown once.
             */
            otpauth_uri: string;
            /**
             * Secret
             * @description Base32 secret for manual entry. Shown once; stored only encrypted.
             */
            secret: string;
        };
        /** MfaRecoveryCodes */
        MfaRecoveryCodes: {
            /**
             * Recovery Codes
             * @description Single-use codes, shown once. Store them offline.
             */
            recovery_codes: string[];
        };
        /** MfaStatus */
        MfaStatus: {
            /** Enabled */
            enabled: boolean;
            /** Enrolment Pending */
            enrolment_pending: boolean;
            /** Recovery Codes Remaining */
            recovery_codes_remaining: number;
        };
        /** MfaVerifyRequest */
        MfaVerifyRequest: {
            /** Challenge Token */
            challenge_token: string;
            /**
             * Code
             * @default null
             */
            code: string | null;
            /**
             * Recovery Code
             * @default null
             */
            recovery_code: string | null;
        };
        /**
         * ModelOutput
         * @description The JSON shape the model is asked to produce (validated before anything is stored or shown).
         */
        ModelOutput: {
            /**
             * Confidence
             * @enum {string}
             */
            confidence: "low" | "medium" | "high";
            /**
             * Limitations
             * @default []
             */
            limitations: string[];
            /**
             * Missing Evidence
             * @default []
             */
            missing_evidence: string[];
            /**
             * Recommendations
             * @default []
             */
            recommendations: components["schemas"]["Recommendation"][];
            /** @default null */
            severity_assessment: components["schemas"]["SeverityAssessment"] | null;
            /**
             * Statements
             * @default []
             */
            statements: components["schemas"]["Statement"][];
            /** Summary */
            summary: string;
        };
        /** ModelRef */
        ModelRef: {
            /**
             * Digest
             * @default null
             */
            digest: string | null;
            /** Name */
            name: string;
            /**
             * Provider
             * @default nvidia_nim
             * @enum {string}
             */
            provider: "nvidia_nim" | "ollama_local";
        };
        /**
         * ModuleState
         * @description Phase 4: what a product module can do right now, as the API knows it.
         */
        ModuleState: {
            /** Key */
            key: string;
            /** Label */
            label: string;
            /**
             * Note
             * @default
             */
            note: string;
            /**
             * State
             * @enum {string}
             */
            state: "live" | "not_available" | "restricted";
        };
        /** MonitoringRun */
        MonitoringRun: {
            /**
             * Finished At
             * @default null
             */
            finished_at: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * New Findings
             * @default 0
             */
            new_findings: number;
            /**
             * Outcome
             * @default null
             */
            outcome: ("completed" | "partial" | "source_unconfigured" | "rate_limited" | "timeout" | "source_unavailable" | "failed") | null;
            /**
             * Source Results
             * @default []
             */
            source_results: {
                [key: string]: unknown;
            }[];
            /**
             * Started At
             * Format: date-time
             */
            started_at: string;
            /**
             * Subject Id
             * Format: uuid
             */
            subject_id: string;
        };
        /** MonitoringRunList */
        MonitoringRunList: {
            /** Items */
            items: components["schemas"]["MonitoringRun"][];
        };
        /** NetworkAssetList */
        NetworkAssetList: {
            /** Items */
            items: components["schemas"]["NetworkAssetView"][];
        };
        /** NetworkAssetView */
        NetworkAssetView: {
            /** Address */
            address: string;
            /**
             * Asset Id
             * Format: uuid
             */
            asset_id: string;
            /** Cidr */
            cidr: string;
            /**
             * Kind
             * @default
             */
            kind: string;
            /** Name */
            name: string;
            /**
             * Sources
             * @default []
             */
            sources: string[];
        };
        /** NetworkConnectorCreate */
        NetworkConnectorCreate: {
            /** Name */
            name: string;
        };
        /** NetworkCreate */
        NetworkCreate: {
            /** Cidrs */
            cidrs: string[];
            /**
             * Description
             * @default
             */
            description: string;
            /**
             * Environment
             * @enum {string}
             */
            environment: "office" | "data_centre" | "cloud_vpc" | "laboratory" | "other";
            /** Name */
            name: string;
        };
        /** NetworkDetail */
        NetworkDetail: {
            /** Cidrs */
            cidrs: components["schemas"]["CidrView"][];
            /** Connectors */
            connectors: components["schemas"]["ConnectorView"][];
            network: components["schemas"]["NetworkSummary"];
            service: components["schemas"]["ServiceState"];
        };
        /**
         * NetworkDiscoveryReport
         * @description One batch of observations. `batch` strictly increases; `final` ends the run.
         */
        NetworkDiscoveryReport: {
            /**
             * Addresses Probed
             * @default 0
             */
            addresses_probed: number;
            /** Batch */
            batch: number;
            /**
             * Error
             * @default
             */
            error: string;
            /**
             * Final
             * @default false
             */
            final: boolean;
            /**
             * Hosts
             * @default []
             */
            hosts: components["schemas"]["DiscoveredHostReport"][];
        };
        /** NetworkEventList */
        NetworkEventList: {
            /** Items */
            items: components["schemas"]["NetworkEventView"][];
        };
        /** NetworkEventView */
        NetworkEventView: {
            /**
             * Actor Label
             * @default
             */
            actor_label: string;
            /**
             * Connector Id
             * @default null
             */
            connector_id: string | null;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Kind */
            kind: string;
        };
        /** NetworkList */
        NetworkList: {
            /** Items */
            items: components["schemas"]["NetworkSummary"][];
            service: components["schemas"]["ServiceState"];
            totals: components["schemas"]["NetworkTotals"];
        };
        /**
         * NetworkScanScope
         * @description Read-only view of scanning authorization for this network. Registering or approving a range never grants it.
         */
        NetworkScanScope: {
            /** Connector Online */
            connector_online: boolean;
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * Scanning Authorized
             * @description True only when an explicit approved scope covers an approved range of this network
             */
            scanning_authorized: boolean;
            /**
             * Scopes
             * @description Approved scan scopes (as ranges) that overlap this network's approved ranges
             * @default []
             */
            scopes: string[];
            /** Standing Authorization Active */
            standing_authorization_active: boolean;
        };
        /** NetworkSummary */
        NetworkSummary: {
            /** Cidrs Approved */
            cidrs_approved: number;
            /** Cidrs Pending */
            cidrs_pending: number;
            /**
             * Connection
             * @enum {string}
             */
            connection: "no_connector" | "pending" | "connected" | "offline" | "disabled";
            /** Connectors Online */
            connectors_online: number;
            /** Connectors Total */
            connectors_total: number;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Description
             * @default
             */
            description: string;
            /**
             * Environment
             * @enum {string}
             */
            environment: "office" | "data_centre" | "cloud_vpc" | "laboratory" | "other";
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Seen At
             * @default null
             */
            last_seen_at: string | null;
            /**
             * Last Sync At
             * @default null
             */
            last_sync_at: string | null;
            /**
             * Last Sync Error
             * @default
             */
            last_sync_error: string;
            /** Name */
            name: string;
            /**
             * Routing Model
             * @default current
             * @enum {string}
             */
            routing_model: "current" | "legacy";
            /**
             * State
             * @description Operational state, derived from observations; `ready` needs a connected routing peer, configured access and a passed connectivity check
             * @default registered
             * @enum {string}
             */
            state: "registered" | "pending_enrollment" | "enrolled" | "provisioning" | "ready" | "degraded" | "offline" | "error" | "removed";
            /**
             * State Reason
             * @description Plain-language explanation of the state
             * @default
             */
            state_reason: string;
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "disabled";
            /**
             * Verify Port
             * @default null
             */
            verify_port: number | null;
            /**
             * Verify Target
             * @description The one LAN host (inside an approved range) the connector probes to prove the range is reachable
             * @default null
             */
            verify_target: string | null;
        };
        /** NetworkTotals */
        NetworkTotals: {
            /** Connected */
            connected: number;
            /** Connectors */
            connectors: number;
            /** Connectors Online */
            connectors_online: number;
            /** Networks */
            networks: number;
            /** Offline */
            offline: number;
            /** Pending */
            pending: number;
        };
        /** NetworkUpdate */
        NetworkUpdate: {
            /**
             * Description
             * @default null
             */
            description: string | null;
            /**
             * Environment
             * @default null
             */
            environment: ("office" | "data_centre" | "cloud_vpc" | "laboratory" | "other") | null;
            /**
             * Name
             * @default null
             */
            name: string | null;
            /**
             * Status
             * @default null
             */
            status: ("active" | "disabled") | null;
        };
        /** NetworkVerification */
        NetworkVerification: {
            /**
             * Port
             * @description A TCP port that host listens on (the connector opens one connection, nothing more)
             */
            port: number;
            /**
             * Target
             * @description IPv4 address of one host inside an approved range of this network
             */
            target: string;
        };
        /** NhaiAdminStatus */
        NhaiAdminStatus: {
            backend: components["schemas"]["NhaiStatusCheck"];
            /** Backend Name */
            backend_name: string;
            budget: components["schemas"]["NhaiBudgetStatus"];
            /**
             * Checks
             * @default []
             */
            checks: components["schemas"]["NhaiStatusCheck"][];
            external_gate: components["schemas"]["NhaiExternalGate"];
            /** Failed 24H */
            failed_24h: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /**
             * Last Failure At
             * @default null
             */
            last_failure_at: string | null;
            /**
             * Last Failure Code
             * @default null
             */
            last_failure_code: string | null;
            /**
             * Last Success At
             * @default null
             */
            last_success_at: string | null;
            /**
             * Model
             * @default null
             */
            model: string | null;
            /**
             * Oldest Queued Seconds
             * @default null
             */
            oldest_queued_seconds: number | null;
            /**
             * Organization Scope
             * @default active_organization
             * @constant
             */
            organization_scope: "active_organization";
            /**
             * Outcomes 24H
             * @default []
             */
            outcomes_24h: components["schemas"]["NhaiOutcomeCount"][];
            /** Queued */
            queued: number;
            /** Running */
            running: number;
            /**
             * Service
             * @enum {string}
             */
            service: "healthy" | "degraded" | "disabled" | "unconfigured" | "unavailable" | "unknown";
            /** Succeeded 24H */
            succeeded_24h: number;
            /**
             * Usage 7D
             * @default []
             */
            usage_7d: components["schemas"]["NhaiUsageDay"][];
            /**
             * Usage Retention Days
             * @description 0 keeps usage rows indefinitely; nothing is deleted automatically
             */
            usage_retention_days: number;
            worker: components["schemas"]["NhaiStatusCheck"];
            /**
             * Worker Last Seen At
             * @default null
             */
            worker_last_seen_at: string | null;
        };
        /**
         * NhaiBudgetStatus
         * @description Always `unlimited`: there is no token cap (owner decision 2026-12-08); tokens are metered for the active
         *     organization. The other states are kept so the contract stays compatible with earlier clients.
         */
        NhaiBudgetStatus: {
            /** Daily Budget */
            daily_budget: number;
            /**
             * Remaining
             * @default null
             */
            remaining: number | null;
            /**
             * State
             * @enum {string}
             */
            state: "unlimited" | "within" | "near" | "exhausted";
            /** Used Today */
            used_today: number;
        };
        /**
         * NhaiExternalGate
         * @description The outbound gate to NVIDIA (the only provider). `closed` means the platform switch is off and nothing leaves. Evidence is sent only
         *     for the approved reference types, after redaction; an organization can narrow them further.
         */
        NhaiExternalGate: {
            /**
             * Approved Ref Types
             * @default []
             */
            approved_ref_types: string[];
            /**
             * Never External Ref Types
             * @default []
             */
            never_external_ref_types: string[];
            /**
             * Provider
             * @default nvidia_nim
             */
            provider: string;
            /**
             * Provider Implemented
             * @default false
             */
            provider_implemented: boolean;
            /**
             * State
             * @enum {string}
             */
            state: "closed" | "open_without_approved_types" | "open";
        };
        /**
         * NhaiJob
         * @description One asynchronous NHAAI request. Inference runs in a separate worker; the API only queues and reads jobs.
         *     `result` is present only when `status` is `succeeded`; `error_code` explains every other final state.
         */
        NhaiJob: {
            /** Attempts */
            attempts: number;
            /**
             * Deadline At
             * Format: date-time
             */
            deadline_at: string;
            /**
             * Error Code
             * @default null
             */
            error_code: string | null;
            /**
             * Finished At
             * @default null
             */
            finished_at: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Queued At
             * Format: date-time
             */
            queued_at: string;
            requested_by: components["schemas"]["ActorRef"];
            /** @default null */
            result: components["schemas"]["NhaiResult"] | null;
            /**
             * Started At
             * @default null
             */
            started_at: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "queued" | "running" | "succeeded" | "failed" | "timed_out";
            subject: components["schemas"]["ResourceRef"];
            task: components["schemas"]["NhaiTask"];
        };
        /** NhaiJobList */
        NhaiJobList: {
            /** Items */
            items: components["schemas"]["NhaiJob"][];
        };
        /** NhaiOrgActivity */
        NhaiOrgActivity: {
            /** Awaiting Review */
            awaiting_review: number;
            /** Failed 24H */
            failed_24h: number;
            /**
             * Last Success At
             * @default null
             */
            last_success_at: string | null;
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
            /** Org Name */
            org_name: string;
            /** Queued */
            queued: number;
            /** Running */
            running: number;
            /** Succeeded 24H */
            succeeded_24h: number;
        };
        /**
         * NhaiOrgControls
         * @description The organization's own AI controls. An organization can only narrow what the platform sends to NVIDIA.
         */
        NhaiOrgControls: {
            /**
             * Ai Enabled
             * @default true
             */
            ai_enabled: boolean;
            /**
             * Blocked Ref Types
             * @default []
             */
            blocked_ref_types: string[];
            /**
             * Updated At
             * @default null
             */
            updated_at: string | null;
        };
        /** NhaiOrgControlsSet */
        NhaiOrgControlsSet: {
            /**
             * Ai Enabled
             * @default true
             */
            ai_enabled: boolean;
            /**
             * Blocked Ref Types
             * @default []
             */
            blocked_ref_types: string[];
        };
        /** NhaiOutcomeCount */
        NhaiOutcomeCount: {
            /** Count */
            count: number;
            /** Outcome */
            outcome: string;
        };
        /**
         * NhaiOverview
         * @description NHAAI across the caller's command scope (platform staff), read under each organization's own RLS.
         */
        NhaiOverview: {
            /** Organizations */
            organizations: components["schemas"]["NhaiOrgActivity"][];
            readiness: components["schemas"]["NhaiReadiness"];
        };
        /**
         * NhaiReadiness
         * @description What the API can verify about NHAAI, from records only (the API never contacts the model). `state`:
         *     ready (backend configured, worker heard from recently, no stuck queue), degraded (worker silent or queue waiting
         *     too long, or recent failures only), unavailable (no backend configured).
         */
        NhaiReadiness: {
            /** Awaiting Review */
            awaiting_review: number;
            /** Backend Configured */
            backend_configured: boolean;
            /** Failed 24H */
            failed_24h: number;
            /**
             * Last Success At
             * @default null
             */
            last_success_at: string | null;
            /**
             * Model
             * @default null
             */
            model: string | null;
            /**
             * Oldest Queued Seconds
             * @default null
             */
            oldest_queued_seconds: number | null;
            /**
             * Pilot
             * @description True for a small model run as a limited, labelled pilot (drafts are less reliable)
             */
            pilot: boolean;
            /**
             * Pilot Note
             * @default
             */
            pilot_note: string;
            /** Queued */
            queued: number;
            /**
             * Reasons
             * @default []
             */
            reasons: string[];
            /** Running */
            running: number;
            /**
             * State
             * @enum {string}
             */
            state: "ready" | "degraded" | "unavailable";
            /** Succeeded 24H */
            succeeded_24h: number;
            /**
             * Worker Last Seen At
             * @default null
             */
            worker_last_seen_at: string | null;
            /**
             * Worker State
             * @default unknown
             * @enum {string}
             */
            worker_state: "ok" | "degraded" | "failing" | "unknown";
        };
        /** NhaiResult */
        NhaiResult: {
            /** Citations */
            citations: components["schemas"]["Citation"][];
            /**
             * Confidence
             * @enum {string}
             */
            confidence: "low" | "medium" | "high";
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Latency Ms */
            latency_ms: number;
            /**
             * Limitations
             * @default []
             */
            limitations: string[];
            /**
             * Missing Evidence
             * @description Phase 5: evidence that would change the assessment and is not in the bundle. Always includes the gaps found by the deterministic checker, whatever the model said
             * @default []
             */
            missing_evidence: string[];
            model: components["schemas"]["ModelRef"];
            /**
             * Recommendations
             * @default []
             */
            recommendations: components["schemas"]["Recommendation"][];
            /** @default null */
            review: components["schemas"]["HumanReview"] | null;
            /** @default null */
            severity_assessment: components["schemas"]["SeverityAssessment"] | null;
            /**
             * Statements
             * @default []
             */
            statements: components["schemas"]["Statement"][];
            /**
             * Status
             * @default draft
             * @enum {string}
             */
            status: "draft" | "accepted" | "rejected" | "superseded";
            subject: components["schemas"]["ResourceRef"];
            /** Summary */
            summary: string;
            task: components["schemas"]["NhaiTask"];
            /**
             * Unsupported Statements Dropped
             * @default 0
             */
            unsupported_statements_dropped: number;
            /**
             * Validation Notes
             * @description Phase 5: every deterministic adjustment made to the model output (confidence cap, dropped statements, severity disagreement), so a reviewer sees exactly what was changed and why
             * @default []
             */
            validation_notes: string[];
        };
        /**
         * NhaiReviewRequest
         * @description A human decision on a succeeded job's draft (nhai:review). The reviewer is the signed-in user.
         */
        NhaiReviewRequest: {
            /**
             * Decision
             * @enum {string}
             */
            decision: "accept" | "accept_with_edits" | "reject";
            /**
             * Note
             * @default
             */
            note: string;
        };
        /**
         * NhaiStatusCheck
         * @description One line of the configuration-readiness list. `state` is never `healthy` unless the API has a record showing it.
         */
        NhaiStatusCheck: {
            /**
             * Detail
             * @default
             */
            detail: string;
            /** Key */
            key: string;
            /** Label */
            label: string;
            /**
             * State
             * @enum {string}
             */
            state: "healthy" | "degraded" | "disabled" | "unconfigured" | "unavailable" | "unknown";
        };
        /**
         * NhaiTask
         * @enum {string}
         */
        NhaiTask: "alert_explanation" | "behavioural_insight_summary" | "investigation_assistance" | "case_note_draft" | "finding_explanation" | "asset_summary" | "chat_answer" | "posture_analysis";
        /** NhaiUsageDay */
        NhaiUsageDay: {
            /** Completion Tokens */
            completion_tokens: number;
            /**
             * Day
             * @description UTC date, YYYY-MM-DD
             */
            day: string;
            /** Prompt Tokens */
            prompt_tokens: number;
            /** Requests */
            requests: number;
        };
        /** NotificationList */
        NotificationList: {
            /** Items */
            items: components["schemas"]["NotificationView"][];
            /** Unread */
            unread: number;
        };
        /** NotificationPrefs */
        NotificationPrefs: {
            /**
             * Email Enabled
             * @default true
             */
            email_enabled: boolean;
            /**
             * In App Enabled
             * @default true
             */
            in_app_enabled: boolean;
            /**
             * Muted Kinds
             * @default []
             */
            muted_kinds: string[];
        };
        /** NotificationView */
        NotificationView: {
            /** Body */
            body: string;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Kind */
            kind: string;
            /** Link */
            link: string;
            /**
             * Read At
             * @default null
             */
            read_at: string | null;
            /** Title */
            title: string;
        };
        /**
         * Observable
         * @description A normalized value extracted deterministically from one stored alert.
         */
        Observable: {
            /** Source Field */
            source_field: string;
            type: components["schemas"]["IndicatorType"];
            /** Value */
            value: string;
        };
        /** Observation */
        Observation: {
            /**
             * Check Id
             * @description Scanner check id, e.g. Greenbone NVT OID
             * @default null
             */
            check_id: string | null;
            /**
             * Cves
             * @default []
             */
            cves: string[];
            /**
             * Cvss V3
             * @default null
             */
            cvss_v3: number | null;
            /**
             * Description
             * @default null
             */
            description: string | null;
            /**
             * Detection Family
             * @description Scanner check family; Greenbone 'Local Security Checks' means the host itself was inspected
             * @default null
             */
            detection_family: string | null;
            /**
             * Evidence Ref
             * @default null
             */
            evidence_ref: string | null;
            kind: components["schemas"]["ObservationKind"];
            /**
             * Port
             * @default null
             */
            port: number | null;
            /**
             * Protocol
             * @default null
             */
            protocol: ("tcp" | "udp") | null;
            /**
             * Qod
             * @description Greenbone quality of detection
             * @default null
             */
            qod: number | null;
            /** @default null */
            severity: components["schemas"]["Severity"] | null;
            /**
             * Solution
             * @default null
             */
            solution: string | null;
            target: components["schemas"]["ScopeEntry"];
            /**
             * Title
             * @default null
             */
            title: string | null;
        };
        /**
         * ObservationKind
         * @enum {string}
         */
        ObservationKind: "host" | "service" | "technology" | "finding";
        /** OnboardingAgents */
        OnboardingAgents: {
            /**
             * Active
             * @default 0
             */
            active: number;
            /**
             * Disconnected
             * @default 0
             */
            disconnected: number;
            /**
             * Never Connected
             * @default 0
             */
            never_connected: number;
            /**
             * Pending
             * @default 0
             */
            pending: number;
            /**
             * State
             * @description The agent data source state: connected, local_fixture, unconfigured, unavailable, error
             */
            state: string;
            /**
             * Total
             * @default 0
             */
            total: number;
        };
        /** OnboardingSources */
        OnboardingSources: {
            /**
             * Never Received
             * @default 0
             */
            never_received: number;
            /**
             * Pending Verification
             * @default 0
             */
            pending_verification: number;
            /**
             * Receiving
             * @default 0
             */
            receiving: number;
            /**
             * Total
             * @default 0
             */
            total: number;
        };
        /** OnboardingStatus */
        OnboardingStatus: {
            /**
             * Completed
             * @default 0
             */
            completed: number;
            /**
             * Next Step
             * @default null
             */
            next_step: string | null;
            /**
             * Optional Steps
             * @description Steps that do not count towards completion (not every organization has syslog or agentless sources)
             * @default []
             */
            optional_steps: string[];
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
            /** Org Slug */
            org_slug: string;
            /** Steps */
            steps: {
                [key: string]: boolean;
            };
            /**
             * Total
             * @default 0
             */
            total: number;
        };
        /** OnboardingStep */
        OnboardingStep: {
            /**
             * Detail
             * @default
             */
            detail: string;
            /** Done */
            done: boolean;
            /** Key */
            key: string;
            /** Label */
            label: string;
        };
        /** OnboardingTelemetry */
        OnboardingTelemetry: {
            /**
             * Alerts 24H
             * @default 0
             */
            alerts_24h: number;
            /**
             * Assets
             * @default 0
             */
            assets: number;
            /**
             * Last Alert At
             * @default null
             */
            last_alert_at: string | null;
            /**
             * Vms Enrolled
             * @default 0
             */
            vms_enrolled: number;
        };
        /** OrgAdvisoryList */
        OrgAdvisoryList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["OrgAdvisoryView"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /** OrgAdvisoryView */
        OrgAdvisoryView: {
            /**
             * Acknowledged At
             * @default null
             */
            acknowledged_at: string | null;
            /**
             * Acknowledged By
             * @default
             */
            acknowledged_by: string;
            advisory: components["schemas"]["CtiAdvisoryView"];
            /** Affected Assets */
            affected_assets: number;
            /**
             * Assignee
             * @default
             */
            assignee: string;
            /**
             * Due At
             * @default null
             */
            due_at: string | null;
            /** Open Findings */
            open_findings: number;
            /**
             * Retracted After Receipt
             * @default false
             */
            retracted_after_receipt: boolean;
            /**
             * Verification Status
             * @enum {string}
             */
            verification_status: "none" | "pending_verification" | "verified";
        };
        /** OrgAnalyticsRow */
        OrgAnalyticsRow: {
            /** Alerts 7D */
            alerts_7d: number;
            /** Assets */
            assets: number;
            /** Critical Findings */
            critical_findings: number;
            /** Kind */
            kind: string;
            /**
             * Last Alert At
             * @default null
             */
            last_alert_at: string | null;
            /** Open Alerts */
            open_alerts: number;
            /** Open Cases */
            open_cases: number;
            /** Open Findings */
            open_findings: number;
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
            /** Org Name */
            org_name: string;
            /**
             * Plan Code
             * @default null
             */
            plan_code: string | null;
            /** Status */
            status: string;
            /**
             * Subscription Status
             * @default null
             */
            subscription_status: string | null;
            /** Users */
            users: number;
        };
        /** OrgBillingRow */
        OrgBillingRow: {
            /** Assets */
            assets: number;
            /**
             * Max Assets
             * @default null
             */
            max_assets: number | null;
            /**
             * Max Users
             * @default null
             */
            max_users: number | null;
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
            /** Org Name */
            org_name: string;
            /**
             * Over Limit
             * @default []
             */
            over_limit: string[];
            /**
             * Plan Code
             * @default null
             */
            plan_code: string | null;
            /**
             * Plan Name
             * @default null
             */
            plan_name: string | null;
            /**
             * Renews At
             * @default null
             */
            renews_at: string | null;
            /**
             * Status
             * @default null
             */
            status: string | null;
            /** Users */
            users: number;
        };
        /** OrgDetail */
        OrgDetail: {
            /** Alerts 7D */
            alerts_7d: number;
            /**
             * Archived At
             * @default null
             */
            archived_at: string | null;
            /** Assets */
            assets: number;
            /**
             * Contact Email
             * @default
             */
            contact_email: string;
            /**
             * Contact Name
             * @default
             */
            contact_name: string;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            integrations: components["schemas"]["OrgIntegrations"];
            /**
             * Kind
             * @enum {string}
             */
            kind: "platform" | "client";
            /** Name */
            name: string;
            /**
             * Next Step
             * @default null
             */
            next_step: string | null;
            /**
             * Notes
             * @default
             */
            notes: string;
            onboarding: components["schemas"]["OnboardingStatus"];
            /** Onboarding Completed */
            onboarding_completed: number;
            /** Onboarding Total */
            onboarding_total: number;
            /** Open Cases */
            open_cases: number;
            /** Sites */
            sites: number;
            /** Slug */
            slug: string;
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "suspended" | "archived";
            /**
             * Status Reason
             * @default
             */
            status_reason: string;
            /**
             * Timezone
             * @default UTC
             */
            timezone: string;
            /**
             * Updated At
             * @default null
             */
            updated_at: string | null;
            /** Users */
            users: number;
        };
        /** OrgDirectory */
        OrgDirectory: {
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Items */
            items: components["schemas"]["OrgDirectoryRow"][];
            /** Total */
            total: number;
        };
        /** OrgDirectoryRow */
        OrgDirectoryRow: {
            /** Alerts 7D */
            alerts_7d: number;
            /** Assets */
            assets: number;
            /**
             * Contact Email
             * @default
             */
            contact_email: string;
            /**
             * Contact Name
             * @default
             */
            contact_name: string;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            integrations: components["schemas"]["OrgIntegrations"];
            /**
             * Kind
             * @enum {string}
             */
            kind: "platform" | "client";
            /** Name */
            name: string;
            /**
             * Next Step
             * @default null
             */
            next_step: string | null;
            /** Onboarding Completed */
            onboarding_completed: number;
            /** Onboarding Total */
            onboarding_total: number;
            /** Open Cases */
            open_cases: number;
            /** Sites */
            sites: number;
            /** Slug */
            slug: string;
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "suspended" | "archived";
            /**
             * Status Reason
             * @default
             */
            status_reason: string;
            /**
             * Timezone
             * @default UTC
             */
            timezone: string;
            /**
             * Updated At
             * @default null
             */
            updated_at: string | null;
            /** Users */
            users: number;
        };
        /** OrgIntegrations */
        OrgIntegrations: {
            /**
             * Health
             * @enum {string}
             */
            health: "ok" | "attention" | "not_configured" | "inactive";
            /**
             * Last Alert At
             * @default null
             */
            last_alert_at: string | null;
            /** Log Sources */
            log_sources: number;
            /** Log Sources Disabled */
            log_sources_disabled: number;
            /**
             * Log Sources Never
             * @description Enabled sources that have not sent any event yet
             */
            log_sources_never: number;
            /**
             * Log Sources Receiving
             * @description Enabled sources with an event in the last hour
             */
            log_sources_receiving: number;
            /**
             * Notes
             * @description Why the health is what it is, one line per finding
             * @default []
             */
            notes: string[];
            /** Service Identities */
            service_identities: number;
            /**
             * Wazuh Agents
             * @description Wazuh agents reconciled into the organization's asset inventory
             */
            wazuh_agents: number;
            /** Wazuh Groups */
            wazuh_groups: number;
        };
        /** OrgList */
        OrgList: {
            /**
             * All Organizations
             * @description True for super_admin: the list is every active organisation
             */
            all_organizations: boolean;
            /** Items */
            items: components["schemas"]["OrgSummary"][];
        };
        /** OrgPortalUpdate */
        OrgPortalUpdate: {
            /**
             * Display Name
             * @default
             */
            display_name: string;
            /**
             * Portal Enabled
             * @default false
             */
            portal_enabled: boolean;
            /**
             * Portal Subdomain
             * @default null
             */
            portal_subdomain: string | null;
            /**
             * Primary Color
             * @default null
             */
            primary_color: string | null;
            /**
             * Secondary Color
             * @default null
             */
            secondary_color: string | null;
        };
        /** OrgPortalView */
        OrgPortalView: {
            /**
             * Contrast Primary On White
             * @default null
             */
            contrast_primary_on_white: number | null;
            /** Display Name */
            display_name: string;
            /** Has Logo */
            has_logo: boolean;
            /**
             * Logo Sha256
             * @default null
             */
            logo_sha256: string | null;
            /** Portal Enabled */
            portal_enabled: boolean;
            /**
             * Portal Subdomain
             * @default null
             */
            portal_subdomain: string | null;
            /**
             * Primary Color
             * @default null
             */
            primary_color: string | null;
            /**
             * Secondary Color
             * @default null
             */
            secondary_color: string | null;
            /**
             * Text On Primary
             * @default null
             */
            text_on_primary: string | null;
            /**
             * Theme Applied
             * @description True when the primary color passes the contrast check and themes the portal
             * @default false
             */
            theme_applied: boolean;
            /**
             * Url
             * @description The portal address, when enabled and the installation has a base domain
             * @default null
             */
            url: string | null;
            /**
             * Warnings
             * @default []
             */
            warnings: string[];
        };
        /**
         * OrgPosture
         * @description One organization's security posture, computed from its own records at request time.
         */
        OrgPosture: {
            /**
             * Alerts 24H
             * @default 0
             */
            alerts_24h: number;
            /**
             * Assets
             * @default 0
             */
            assets: number;
            /**
             * Critical Alerts 24H
             * @default 0
             */
            critical_alerts_24h: number;
            /**
             * Critical Cases
             * @default 0
             */
            critical_cases: number;
            /**
             * Critical Findings
             * @default 0
             */
            critical_findings: number;
            /**
             * High Alerts 24H
             * @default 0
             */
            high_alerts_24h: number;
            /**
             * Intel Matches 7D
             * @default 0
             */
            intel_matches_7d: number;
            /**
             * Last Alert At
             * @default null
             */
            last_alert_at: string | null;
            /**
             * Nhai Awaiting Review
             * @default 0
             */
            nhai_awaiting_review: number;
            /**
             * Nhai Failed 24H
             * @default 0
             */
            nhai_failed_24h: number;
            /**
             * Nhai Queued
             * @default 0
             */
            nhai_queued: number;
            /**
             * Open Alerts
             * @default 0
             */
            open_alerts: number;
            /**
             * Open Cases
             * @default 0
             */
            open_cases: number;
            /**
             * Open Findings
             * @default 0
             */
            open_findings: number;
            org: components["schemas"]["CommandOrg"];
            /**
             * Overdue Remediation
             * @default 0
             */
            overdue_remediation: number;
            /**
             * Posture
             * @enum {string}
             */
            posture: "critical" | "elevated" | "normal" | "no_data";
            /**
             * Posture Reasons
             * @default []
             */
            posture_reasons: string[];
            /**
             * Reports 7D
             * @default 0
             */
            reports_7d: number;
            /**
             * Scan Policy Enabled
             * @default false
             */
            scan_policy_enabled: boolean;
            /**
             * Scans Failed 7D
             * @default 0
             */
            scans_failed_7d: number;
            /**
             * Scans Running
             * @default 0
             */
            scans_running: number;
            /**
             * Soar Pending Approvals
             * @default 0
             */
            soar_pending_approvals: number;
            /**
             * Soar Runs 7D
             * @default 0
             */
            soar_runs_7d: number;
        };
        /**
         * OrgStatusChange
         * @description suspended: members cannot sign in or switch to it; telemetry keeps arriving. archived: kept for the record; it
         *     must hold no Wazuh group mapping and no live log source first, so no event can reach it.
         */
        OrgStatusChange: {
            /** Reason */
            reason: string;
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "suspended" | "archived";
        };
        /** OrgSummary */
        OrgSummary: {
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Name */
            name: string;
            /** Slug */
            slug: string;
        };
        /**
         * OrgUpdate
         * @description Profile fields; a field left out (null) is unchanged. The slug never changes (it identifies the organization).
         */
        OrgUpdate: {
            /**
             * Contact Email
             * @default null
             */
            contact_email: string | null;
            /**
             * Contact Name
             * @default null
             */
            contact_name: string | null;
            /**
             * Name
             * @default null
             */
            name: string | null;
            /**
             * Notes
             * @default null
             */
            notes: string | null;
            /**
             * Timezone
             * @default null
             */
            timezone: string | null;
        };
        /**
         * OutcomeStatus
         * @enum {string}
         */
        OutcomeStatus: "succeeded" | "skipped_not_configured" | "failed" | "cancelled" | "dry_run";
        /** OverlayEnrollment */
        OverlayEnrollment: {
            /** Management Url */
            management_url: string;
            /**
             * Peer Name
             * @description The name this connector registers under in the private network service
             */
            peer_name: string;
            /**
             * Setup Key
             * @description One-time key; the installer uses it once and discards it
             */
            setup_key: string;
        };
        /** OverviewSection */
        OverviewSection: {
            /**
             * Detail
             * @default
             */
            detail: string;
            /** Key */
            key: string;
            /**
             * State
             * @enum {string}
             */
            state: "ok" | "not_permitted" | "error";
        };
        /**
         * PasswordChangeRequest
         * @description POST /api/v1/auth/password. The new password must differ from the current one; other sessions are revoked.
         */
        PasswordChangeRequest: {
            /** Current Password */
            current_password: string;
            /** New Password */
            new_password: string;
        };
        /** PhishSubmission */
        PhishSubmission: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Host */
            host: string;
            /** Id */
            id: string;
            /**
             * Note
             * @default
             */
            note: string;
            /**
             * State
             * @enum {string}
             */
            state: "queued" | "confirmed_phishing" | "benign";
            /** Submitted By */
            submitted_by: string;
            /** Url */
            url: string;
            /**
             * Visited
             * @default false
             */
            visited: boolean;
        };
        /** PhishSubmissionList */
        PhishSubmissionList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["PhishSubmission"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /** PhishSubmit */
        PhishSubmit: {
            /**
             * Note
             * @default
             */
            note: string;
            /** Url */
            url: string;
        };
        /** PhishingCandidate */
        PhishingCandidate: {
            /** Domain */
            domain: string;
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Resembles */
            resembles: string;
            risk: components["schemas"]["Severity"];
            /** Similarity */
            similarity: number;
            /**
             * Status
             * @enum {string}
             */
            status: "new" | "investigating" | "confirmed" | "dismissed" | "takedown_requested";
        };
        /** PlannedStage */
        PlannedStage: {
            /** Activity */
            activity: string;
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * Engine
             * @enum {string}
             */
            engine: "nmap" | "subfinder" | "dnsx" | "httpx" | "greenbone" | "wazuh" | "nuclei";
            /**
             * Finished At
             * @default null
             */
            finished_at: string | null;
            /**
             * Job Id
             * @default null
             */
            job_id: string | null;
            /** Key */
            key: string;
            /**
             * Reason
             * @default
             */
            reason: string;
            /**
             * Started At
             * @default null
             */
            started_at: string | null;
            /**
             * State
             * @enum {string}
             */
            state: "planned" | "waiting" | "queued" | "running" | "completed" | "failed" | "cancelled" | "skipped";
        };
        /** PlatformAnalytics */
        PlatformAnalytics: {
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Organizations */
            organizations: components["schemas"]["OrgAnalyticsRow"][];
            /** Totals */
            totals: {
                [key: string]: number;
            };
        };
        /** PlatformBackupState */
        PlatformBackupState: {
            /**
             * Last Drill At
             * @default null
             */
            last_drill_at: string | null;
            /**
             * Last Drill Status
             * @default null
             */
            last_drill_status: string | null;
            /**
             * Last Succeeded At
             * @default null
             */
            last_succeeded_at: string | null;
            /** Note */
            note: string;
            /**
             * Visible
             * @description False when the caller may not read platform backup history
             */
            visible: boolean;
        };
        /** PlatformHealth */
        PlatformHealth: {
            /** Components */
            components: components["schemas"]["ComponentHealth"][];
            /** Failures 24H */
            failures_24h: {
                [key: string]: unknown;
            }[];
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Queues */
            queues: {
                [key: string]: unknown;
            };
            /** Workers */
            workers: {
                [key: string]: unknown;
            }[];
        };
        /**
         * PlatformStatus
         * @description Phase 4 dashboard readiness. Connector states come from configuration and real checks only.
         */
        PlatformStatus: {
            /** Connectors */
            connectors: components["schemas"]["ConnectorState"][];
            /**
             * Database
             * @enum {string}
             */
            database: "ok" | "unavailable";
            /** Migration */
            migration: string;
            /** Modules */
            modules: components["schemas"]["ModuleState"][];
        };
        /** PlaybookCount */
        PlaybookCount: {
            /** Failed */
            failed: number;
            /** Playbook */
            playbook: string;
            /** Runs */
            runs: number;
        };
        /** PlaybookCreate */
        PlaybookCreate: {
            /**
             * Description
             * @default
             */
            description: string;
            /**
             * @default {
             *       "automatic": false,
             *       "max_runs_per_day": 20,
             *       "min_case_severity": "low",
             *       "modes": [
             *         "dry_run"
             *       ]
             *     }
             */
            execution_policy: components["schemas"]["PlaybookExecutionPolicy"];
            /** Name */
            name: string;
            /** Steps */
            steps: components["schemas"]["PlaybookStep"][];
            /** Title */
            title: string;
            /**
             * @default {
             *       "min_level": 0,
             *       "mitre": [],
             *       "rule_ids": []
             *     }
             */
            triggers: components["schemas"]["PlaybookTriggers"];
        };
        /**
         * PlaybookExecutionPolicy
         * @description Consolidation: how an APPROVED playbook version may run. Live mode still needs the organization's response
         *     policy (live_enabled); this policy can only narrow that. `automatic`: the version may also be started by NovrSOAR
         *     automation when a new alert matches its triggers (the organization's automation must be on as well). A
         *     consequential step of an automatic run proceeds without a person only when the organization's policy
         *     pre-authorizes the action and every guard passes; otherwise it waits for a human approval.
         */
        PlaybookExecutionPolicy: {
            /**
             * Automatic
             * @default false
             */
            automatic: boolean;
            /**
             * Max Runs Per Day
             * @default 20
             */
            max_runs_per_day: number;
            /**
             * Min Case Severity
             * @default low
             * @enum {string}
             */
            min_case_severity: "low" | "medium" | "high" | "critical";
            /**
             * Modes
             * @default [
             *       "dry_run"
             *     ]
             */
            modes: components["schemas"]["ExecutionMode"][];
        };
        /**
         * PlaybookExecutionRequest
         * @description Requested by an analyst/manager for a case. Creates a run in state pending (or awaiting_approval).
         */
        PlaybookExecutionRequest: {
            /**
             * Case Id
             * Format: uuid
             */
            case_id: string;
            /**
             * Idempotency Key
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            idempotency_key: string;
            /** @default dry_run */
            mode: components["schemas"]["ExecutionMode"];
            /**
             * Playbook Id
             * Format: uuid
             */
            playbook_id: string;
            /** Playbook Version */
            playbook_version: number;
        };
        /** PlaybookList */
        PlaybookList: {
            /** Items */
            items: components["schemas"]["PlaybookView"][];
        };
        /** PlaybookRecommendation */
        PlaybookRecommendation: {
            /** Matched On */
            matched_on: string[];
            playbook: components["schemas"]["PlaybookView"];
            /**
             * Proposed Targets
             * @default {}
             */
            proposed_targets: {
                [key: string]: string;
            };
        };
        /**
         * PlaybookReview
         * @description Approve or reject a version that is pending approval. The author can never approve their own version.
         */
        PlaybookReview: {
            /**
             * Decision
             * @enum {string}
             */
            decision: "approve" | "reject";
            /** Note */
            note: string;
        };
        /** PlaybookStep */
        PlaybookStep: {
            action: components["schemas"]["ActionType"];
            /**
             * Max Attempts
             * @default 3
             */
            max_attempts: number;
            /**
             * Parameters
             * @default {}
             */
            parameters: {
                [key: string]: string | number | boolean | string[];
            };
            /** Step Key */
            step_key: string;
            /**
             * Timeout Seconds
             * @default 120
             */
            timeout_seconds: number;
        };
        /**
         * PlaybookTriggers
         * @description Deterministic recommendation criteria matched against a case's alerts (never auto-executed).
         */
        PlaybookTriggers: {
            /**
             * Min Level
             * @default 0
             */
            min_level: number;
            /**
             * Mitre
             * @default []
             */
            mitre: string[];
            /**
             * Rule Ids
             * @default []
             */
            rule_ids: string[];
        };
        /** PlaybookValidation */
        PlaybookValidation: {
            /**
             * Checked At
             * Format: date-time
             */
            checked_at: string;
            /**
             * Errors
             * @default []
             */
            errors: string[];
            /** Valid */
            valid: boolean;
            /**
             * Warnings
             * @default []
             */
            warnings: string[];
        };
        /** PlaybookVersionList */
        PlaybookVersionList: {
            /** Items */
            items: components["schemas"]["PlaybookView"][];
            /** Name */
            name: string;
        };
        /** PlaybookView */
        PlaybookView: {
            /**
             * Approved At
             * @default null
             */
            approved_at: string | null;
            /** @default null */
            approved_by: components["schemas"]["ActorRef"] | null;
            /**
             * Builtin
             * @description The NovrSOC standard playbook (platform release): runs on qualifying cases; its consequential steps always wait for an independent person
             * @default false
             */
            builtin: boolean;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Created By Label
             * @default
             */
            created_by_label: string;
            /**
             * Description
             * @default
             */
            description: string;
            /** Enabled */
            enabled: boolean;
            /**
             * @default {
             *       "automatic": false,
             *       "max_runs_per_day": 20,
             *       "min_case_severity": "low",
             *       "modes": [
             *         "dry_run"
             *       ]
             *     }
             */
            execution_policy: components["schemas"]["PlaybookExecutionPolicy"];
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Name */
            name: string;
            /**
             * Review Note
             * @default
             */
            review_note: string;
            /**
             * Status
             * @description Consolidation: only an approved, enabled version can run
             * @default draft
             * @enum {string}
             */
            status: "draft" | "validated" | "pending_approval" | "approved" | "retired";
            /** Steps */
            steps: components["schemas"]["PlaybookStep"][];
            /** Title */
            title: string;
            triggers: components["schemas"]["PlaybookTriggers"];
            /** @default null */
            validation: components["schemas"]["PlaybookValidation"] | null;
            /** Version */
            version: number;
        };
        /**
         * PolicyWindow
         * @description A weekly window in the policy's timezone during which scans of the organization may run.
         */
        PolicyWindow: {
            /** End Minute */
            end_minute: number;
            /** Start Minute */
            start_minute: number;
            /**
             * Weekday
             * @description 0 = Monday
             */
            weekday: number;
        };
        /** PortalBranding */
        PortalBranding: {
            /** Display Name */
            display_name: string;
            /**
             * Logo Url
             * @description Relative URL of the logo, versioned by its digest
             * @default null
             */
            logo_url: string | null;
            /**
             * Primary Color
             * @default null
             */
            primary_color: string | null;
            /**
             * Secondary Color
             * @default null
             */
            secondary_color: string | null;
            /**
             * Text On Primary
             * @default #ffffff
             */
            text_on_primary: string;
            /**
             * @description Applied throughout the portal; null when the colors are not approved
             * @default null
             */
            theme: components["schemas"]["PortalTheme"] | null;
        };
        /** PortalInfo */
        PortalInfo: {
            /** @default null */
            branding: components["schemas"]["PortalBranding"] | null;
            /**
             * Kind
             * @enum {string}
             */
            kind: "platform" | "tenant";
            /** @default null */
            organization: components["schemas"]["PortalOrg"] | null;
        };
        /** PortalOrg */
        PortalOrg: {
            /** Name */
            name: string;
            /** Slug */
            slug: string;
        };
        /**
         * PortalTheme
         * @description An APPROVED theme: derived from the organization's primary color only when it reaches WCAG AA against white.
         */
        PortalTheme: {
            /** On Primary */
            on_primary: string;
            /** Primary */
            primary: string;
            /** Primary Fill */
            primary_fill: string;
            /** Primary Hover */
            primary_hover: string;
            /** Tint Dark */
            tint_dark: string;
            /** Tint Light */
            tint_light: string;
        };
        /**
         * PostureAnalysisRequest
         * @description Combined analysis: the organization's SIEM alerts, VMS findings, assets, cases, Threat Insights matches, SOAR
         *     activity, remediation and posture over a window, as cited aggregates. `platform`: NovrSOC platform staff with the
         *     platform organization active get per-organization aggregates of their command scope (no record crosses tenants;
         *     the job is stored in the platform organization).
         */
        PostureAnalysisRequest: {
            /**
             * Scope
             * @default organization
             * @enum {string}
             */
            scope: "organization" | "platform";
            /**
             * Window Days
             * @default 7
             */
            window_days: number;
        };
        /** PostureAssessment */
        PostureAssessment: {
            /** Areas */
            areas: components["schemas"]["ControlArea"][];
            compliance: components["schemas"]["ComplianceView"];
            /** Gaps */
            gaps: components["schemas"]["PostureGap"][];
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Remediation Trend */
            remediation_trend: components["schemas"]["TrendPoint"][];
            score: components["schemas"]["PostureScore"];
        };
        /** PostureGap */
        PostureGap: {
            /** Detail */
            detail: string;
            /** Href */
            href: string;
            /** Key */
            key: string;
            /**
             * Severity
             * @enum {string}
             */
            severity: "critical" | "high" | "medium" | "low";
            /** Title */
            title: string;
        };
        /** PostureHistory */
        PostureHistory: {
            /**
             * Bucket
             * @enum {string}
             */
            bucket: "day" | "week";
            /**
             * Change
             * @description Latest score minus the earliest score in the window; absent unless both exist
             * @default null
             */
            change: number | null;
            /** Days */
            days: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /**
             * Latest Measures
             * @default []
             */
            latest_measures: {
                [key: string]: string | number | null;
            }[];
            /**
             * Notes
             * @default []
             */
            notes: string[];
            /** Points */
            points: components["schemas"]["PosturePoint"][];
        };
        /** PosturePoint */
        PosturePoint: {
            /** Coverage Percent */
            coverage_percent: number;
            /** Gaps */
            gaps: number;
            /** Score */
            score: number | null;
            /** State */
            state: string;
            /**
             * Taken On
             * Format: date
             */
            taken_on: string;
        };
        /** PostureScore */
        PostureScore: {
            /**
             * Contributing
             * @default []
             */
            contributing: string[];
            /** Coverage Percent */
            coverage_percent: number;
            /**
             * Excluded
             * @default []
             */
            excluded: string[];
            /** Method */
            method: string;
            /**
             * Score
             * @default null
             */
            score: number | null;
            /**
             * State
             * @enum {string}
             */
            state: "ok" | "insufficient_data";
        };
        /** Priority */
        Priority: {
            /** Detail */
            detail: string;
            /** Href */
            href: string;
            /** Kind */
            kind: string;
            /**
             * Severity
             * @enum {string}
             */
            severity: "critical" | "high" | "medium" | "low";
            /** Title */
            title: string;
        };
        /** ProductItem */
        ProductItem: {
            /** Affected Versions */
            affected_versions: string[];
            /** Cves */
            cves: number;
            /** Excluded Versions */
            excluded_versions: string[];
            /**
             * Incomplete Matches
             * @description Matches without a complete version range; they stay under review
             */
            incomplete_matches: number;
            /** Product */
            product: string;
            /** Vendor */
            vendor: string;
        };
        /** ProductList */
        ProductList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["ProductItem"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /** ProfileStage */
        ProfileStage: {
            /**
             * Activity
             * @enum {string}
             */
            activity: "discovery" | "ports" | "vuln_openvas" | "vuln_nuclei" | "wazuh_snapshot";
            /**
             * Engine
             * @enum {string}
             */
            engine: "nmap" | "subfinder" | "dnsx" | "httpx" | "greenbone" | "wazuh" | "nuclei";
            /** Key */
            key: string;
            /** Purpose */
            purpose: string;
        };
        /** QuarantineSummary */
        QuarantineSummary: {
            /** By Reason */
            by_reason: {
                [key: string]: number;
            };
            /** Last 24H */
            last_24h: number;
            /**
             * Unattributed Sources
             * @default []
             */
            unattributed_sources: components["schemas"]["QuarantinedSource"][];
            /** Unmapped Groups */
            unmapped_groups: string[];
        };
        /**
         * QuarantinedSource
         * @description Events of the Wazuh manager (agent 000) that no live registration could attribute.
         */
        QuarantinedSource: {
            /** Events */
            events: number;
            /**
             * Kind
             * @enum {string}
             */
            kind: "syslog" | "agentless" | "manager_local";
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            /** Reason */
            reason: string;
            /**
             * Value
             * @description The sender IP (syslog), the agentless host, or the manager's local log location
             */
            value: string;
        };
        /** Quota */
        Quota: {
            /** Max Concurrency */
            max_concurrency: number;
            /** Requests Per Minute */
            requests_per_minute: number;
            /** Tokens Per Day */
            tokens_per_day: number;
        };
        /** QuotaStatus */
        QuotaStatus: {
            /**
             * Key Id
             * Format: uuid
             */
            key_id: string;
            quota: components["schemas"]["Quota"];
            /** Requests This Minute */
            requests_this_minute: number;
            /** Tokens Today */
            tokens_today: number;
        };
        /** ReadinessCheck */
        ReadinessCheck: {
            /**
             * Detail
             * @default
             */
            detail: string;
            /** Name */
            name: string;
            /** Ok */
            ok: boolean;
        };
        /** ReadinessResponse */
        ReadinessResponse: {
            /** Checks */
            checks: components["schemas"]["ReadinessCheck"][];
            /**
             * Status
             * @enum {string}
             */
            status: "ready" | "not_ready";
        };
        /** RecipientAdd */
        RecipientAdd: {
            /**
             * Channel
             * @default in_app
             * @enum {string}
             */
            channel: "email" | "in_app";
            /**
             * User Id
             * Format: uuid
             */
            user_id: string;
        };
        /** RecipientIn */
        RecipientIn: {
            /**
             * Channel
             * @default in_app
             * @enum {string}
             */
            channel: "email" | "in_app";
            /**
             * User Id
             * Format: uuid
             */
            user_id: string;
        };
        /** RecipientView */
        RecipientView: {
            /**
             * Channel
             * @enum {string}
             */
            channel: "email" | "in_app";
            /**
             * Display Name
             * @default
             */
            display_name: string;
            /** Email */
            email: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * User Id
             * Format: uuid
             */
            user_id: string;
        };
        /** Recommendation */
        Recommendation: {
            /** @default null */
            action: components["schemas"]["ActionType"] | null;
            /** Citation Ids */
            citation_ids: string[];
            /**
             * Executes Automatically
             * @default false
             * @constant
             */
            executes_automatically: false;
            /** Requires Human Approval */
            requires_human_approval: boolean;
            /** Text */
            text: string;
        };
        /** RecommendationList */
        RecommendationList: {
            /**
             * Case Id
             * Format: uuid
             */
            case_id: string;
            /** Items */
            items: components["schemas"]["PlaybookRecommendation"][];
        };
        /**
         * RecoveryDecision
         * @description assess / approve / reject / not_recoverable, by someone other than the requester (recovery:manage).
         */
        RecoveryDecision: {
            /**
             * Backup Reference
             * @default
             */
            backup_reference: string;
            /**
             * Decision
             * @enum {string}
             */
            decision: "assess" | "approve" | "reject" | "not_recoverable";
            /** Reason */
            reason: string;
        };
        /** RecoveryEventView */
        RecoveryEventView: {
            /** Actor Label */
            actor_label: string;
            /** Body */
            body: string;
            /**
             * Details
             * @default {}
             */
            details: {
                [key: string]: unknown;
            };
            /** Id */
            id: number;
            /**
             * Kind
             * @enum {string}
             */
            kind: "submitted" | "status_changed" | "note" | "evidence" | "verification";
            /**
             * Occurred At
             * Format: date-time
             */
            occurred_at: string;
        };
        /** RecoveryPlanCreate */
        RecoveryPlanCreate: {
            /**
             * Backup Source
             * @enum {string}
             */
            backup_source: "novrsoc_platform_backup" | "external_provider" | "manual_procedure";
            /** Name */
            name: string;
            /**
             * Owning Unit
             * @default
             */
            owning_unit: string;
            /**
             * Procedure
             * @default
             */
            procedure: string;
            /**
             * Provider Name
             * @default
             */
            provider_name: string;
            /**
             * Rpo Minutes
             * @default null
             */
            rpo_minutes: number | null;
            /**
             * Rto Minutes
             * @default null
             */
            rto_minutes: number | null;
            /** Scope */
            scope: string;
        };
        /** RecoveryPlanList */
        RecoveryPlanList: {
            /** Items */
            items: components["schemas"]["RecoveryPlanView"][];
        };
        /** RecoveryPlanTested */
        RecoveryPlanTested: {
            /** Note */
            note: string;
            /**
             * Tested At
             * Format: date-time
             */
            tested_at: string;
        };
        /** RecoveryPlanView */
        RecoveryPlanView: {
            /**
             * Backup Source
             * @enum {string}
             */
            backup_source: "novrsoc_platform_backup" | "external_provider" | "manual_procedure";
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Execution
             * @description What NovrSOC can actually do for this plan
             */
            execution: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Tested At
             * @default null
             */
            last_tested_at: string | null;
            /** Name */
            name: string;
            /**
             * Owning Unit
             * @default
             */
            owning_unit: string;
            /**
             * Procedure
             * @default
             */
            procedure: string;
            /**
             * Provider Name
             * @default
             */
            provider_name: string;
            /**
             * Rpo Minutes
             * @default null
             */
            rpo_minutes: number | null;
            /**
             * Rto Minutes
             * @default null
             */
            rto_minutes: number | null;
            /** Scope */
            scope: string;
            /**
             * Updated At
             * Format: date-time
             */
            updated_at: string;
        };
        /** RecoveryProgress */
        RecoveryProgress: {
            /**
             * Evidence
             * @default []
             */
            evidence: string[];
            /** Note */
            note: string;
            /**
             * Recovered Point
             * @default null
             */
            recovered_point: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "in_progress" | "completed";
        };
        /** RecoveryRequestCreate */
        RecoveryRequestCreate: {
            /** Affected Data */
            affected_data: string;
            /** Description */
            description: string;
            /**
             * Loss Detected At
             * Format: date-time
             */
            loss_detected_at: string;
            /**
             * Plan Id
             * @default null
             */
            plan_id: string | null;
            /**
             * Requested Recovery Point
             * @default null
             */
            requested_recovery_point: string | null;
            /** Title */
            title: string;
        };
        /** RecoveryRequestList */
        RecoveryRequestList: {
            /** Items */
            items: components["schemas"]["RecoveryRequestView"][];
        };
        /** RecoveryRequestView */
        RecoveryRequestView: {
            /**
             * Achieved Rpo Minutes
             * @default null
             */
            achieved_rpo_minutes: number | null;
            /**
             * Achieved Rto Minutes
             * @default null
             */
            achieved_rto_minutes: number | null;
            /** Affected Data */
            affected_data: string;
            /**
             * Backup Reference
             * @default
             */
            backup_reference: string;
            /**
             * Backup Source
             * @default null
             */
            backup_source: ("novrsoc_platform_backup" | "external_provider" | "manual_procedure") | null;
            /**
             * Completed At
             * @default null
             */
            completed_at: string | null;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** @default null */
            decided_by: components["schemas"]["ActorRef"] | null;
            /**
             * Decision Reason
             * @default null
             */
            decision_reason: string | null;
            /** Description */
            description: string;
            /**
             * Events
             * @default []
             */
            events: components["schemas"]["RecoveryEventView"][];
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Loss Detected At
             * Format: date-time
             */
            loss_detected_at: string;
            /**
             * Plan Id
             * @default null
             */
            plan_id: string | null;
            /**
             * Plan Name
             * @default null
             */
            plan_name: string | null;
            /**
             * Recovered Point
             * @default null
             */
            recovered_point: string | null;
            requested_by: components["schemas"]["ActorRef"];
            /**
             * Requested Recovery Point
             * @default null
             */
            requested_recovery_point: string | null;
            /**
             * Rpo Target Minutes
             * @default null
             */
            rpo_target_minutes: number | null;
            /**
             * Rto Target Minutes
             * @default null
             */
            rto_target_minutes: number | null;
            /**
             * Started At
             * @default null
             */
            started_at: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "submitted" | "assessing" | "approved" | "in_progress" | "completed" | "rejected" | "not_recoverable";
            /** Title */
            title: string;
            /**
             * Verification
             * @enum {string}
             */
            verification: "pending" | "verified" | "failed" | "not_applicable";
        };
        /** RecoveryVerification */
        RecoveryVerification: {
            /** Note */
            note: string;
            /**
             * Result
             * @enum {string}
             */
            result: "verified" | "failed" | "not_applicable";
        };
        /** RecurringBehavior */
        RecurringBehavior: {
            /** Agent Name */
            agent_name: string;
            /** Count */
            count: number;
            /** Days Seen */
            days_seen: number;
            /** Description */
            description: string;
            /** Rule Id */
            rule_id: string;
        };
        /**
         * RejectReason
         * @enum {string}
         */
        RejectReason: "key_invalid" | "key_revoked_or_expired" | "wrong_lane" | "model_not_allowed" | "rate_limited" | "daily_quota_exhausted" | "concurrency_limit" | "input_too_large" | "timeout" | "backend_unavailable";
        /** RejectedRow */
        RejectedRow: {
            /** Line */
            line: number;
            /** Reason */
            reason: string;
        };
        /** RelatedObject */
        RelatedObject: {
            /**
             * Edge
             * @enum {string}
             */
            edge: "outgoing" | "incoming";
            /** Name */
            name: string;
            /** Relationship Type */
            relationship_type: string;
            /** Stix Id */
            stix_id: string;
            /** Type */
            type: string;
        };
        /** RelationItem */
        RelationItem: {
            /** From Id */
            from_id: string;
            /**
             * From Kind
             * @enum {string}
             */
            from_kind: "actor" | "malware" | "tool" | "campaign" | "technique" | "tactic" | "mitigation";
            /** From Name */
            from_name: string;
            /** Id */
            id: string;
            /** Rel */
            rel: string;
            /** Source */
            source: string;
            /** To Id */
            to_id: string;
            /**
             * To Kind
             * @enum {string}
             */
            to_kind: "actor" | "malware" | "tool" | "campaign" | "technique" | "tactic" | "mitigation";
            /** To Name */
            to_name: string;
        };
        /** RelationList */
        RelationList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["RelationItem"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /** RemediationApprovalDecision */
        RemediationApprovalDecision: {
            /** Approve */
            approve: boolean;
            /** Note */
            note: string;
        };
        /** RemediationApprovalRequest */
        RemediationApprovalRequest: {
            /** Note */
            note: string;
        };
        /** RemediationAssign */
        RemediationAssign: {
            /**
             * Assignee Id
             * @default null
             */
            assignee_id: string | null;
            /**
             * Note
             * @default
             */
            note: string;
            /**
             * Owner Label
             * @default
             */
            owner_label: string;
        };
        /** RemediationBoard */
        RemediationBoard: {
            /** By Stage */
            by_stage: {
                [key: string]: number;
            };
            /** Items */
            items: components["schemas"]["RemediationBoardRow"][];
            /** Overdue */
            overdue: number;
        };
        /** RemediationBoardRow */
        RemediationBoardRow: {
            /** Approval State */
            approval_state: string;
            /**
             * Due At
             * Format: date-time
             */
            due_at: string;
            /**
             * Finding Id
             * Format: uuid
             */
            finding_id: string;
            /** Host */
            host: string;
            /** Overdue */
            overdue: boolean;
            /**
             * Owner Label
             * @default
             */
            owner_label: string;
            /**
             * Priority
             * @enum {string}
             */
            priority: "P1" | "P2" | "P3" | "P4";
            /**
             * Stage
             * @enum {string}
             */
            stage: "open" | "assigned" | "awaiting_approval" | "in_progress" | "fix_reported" | "awaiting_verification" | "verified" | "closed" | "risk_accepted";
            /**
             * Task Id
             * Format: uuid
             */
            task_id: string;
            /** Title */
            title: string;
        };
        /** RemediationTask */
        RemediationTask: {
            /**
             * Asset Id
             * Format: uuid
             */
            asset_id: string;
            /**
             * Due At
             * @default null
             */
            due_at: string | null;
            /** Finding Ids */
            finding_ids: string[];
            /**
             * Fixed Version
             * @description From patch intelligence (OSV) when known
             * @default null
             */
            fixed_version: string | null;
            /**
             * Guidance
             * @default
             */
            guidance: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Owner Id
             * @default null
             */
            owner_id: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "open" | "in_progress" | "done" | "cancelled";
        };
        /** RemediationTaskList */
        RemediationTaskList: {
            /**
             * By Status
             * @default {}
             */
            by_status: {
                [key: string]: number;
            };
            /** Items */
            items: components["schemas"]["RemediationTaskView"][];
            /**
             * Overdue
             * @default 0
             */
            overdue: number;
        };
        /** RemediationTaskUpdate */
        RemediationTaskUpdate: {
            /**
             * Assignee Id
             * @default null
             */
            assignee_id: string | null;
            /**
             * Note
             * @default
             */
            note: string;
            /**
             * Status
             * @default null
             */
            status: ("open" | "in_progress") | null;
        };
        /** RemediationTaskView */
        RemediationTaskView: {
            /**
             * Asset Id
             * @default null
             */
            asset_id: string | null;
            /**
             * Assignee Id
             * @default null
             */
            assignee_id: string | null;
            /**
             * Assignee Label
             * @default null
             */
            assignee_label: string | null;
            /**
             * Due At
             * Format: date-time
             */
            due_at: string;
            /**
             * Finding Id
             * Format: uuid
             */
            finding_id: string;
            /** Finding Status */
            finding_status: string;
            /** Finding Title */
            finding_title: string;
            /** Host */
            host: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Note */
            note: string;
            /** Overdue */
            overdue: boolean;
            /** Priority */
            priority: string;
            severity: components["schemas"]["Severity"];
            /**
             * Status
             * @enum {string}
             */
            status: "open" | "in_progress" | "done" | "cancelled";
            /**
             * Updated At
             * Format: date-time
             */
            updated_at: string;
        };
        /** ReportAnalytics */
        ReportAnalytics: {
            /**
             * Bucket
             * @enum {string}
             */
            bucket: "day" | "week";
            /** By Status */
            by_status: {
                [key: string]: number;
            };
            /** By Type */
            by_type: {
                [key: string]: number;
            };
            /** Days */
            days: number;
            /** Deliveries By Status */
            deliveries_by_status: {
                [key: string]: number;
            };
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /**
             * Notes
             * @default []
             */
            notes: string[];
            /** Reports */
            reports: number;
            /** Schedules Enabled */
            schedules_enabled: number;
            /** Schedules Failing */
            schedules_failing: number;
            /** Trend */
            trend: components["schemas"]["TrendBucket"][];
        };
        /** ReportArtifact */
        ReportArtifact: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Data States
             * @description Honest state of each section's data source, shown in the report
             * @default {}
             */
            data_states: {
                [key: string]: "ok" | "empty" | "integration_unconfigured" | "error" | "local_fixture" | "not_permitted";
            };
            /**
             * Format
             * @enum {string}
             */
            format: "pdf" | "csv" | "json";
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Period End
             * Format: date-time
             */
            period_end: string;
            /**
             * Period Start
             * Format: date-time
             */
            period_start: string;
            /**
             * Sha256
             * @default null
             */
            sha256: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "queued" | "generating" | "ready" | "failed";
            type: components["schemas"]["ReportType"];
        };
        /**
         * ReportDetail
         * @description Phase 4: a generated report with its sections. Unavailable sources are listed as such, never as zero.
         */
        ReportDetail: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Data States
             * @description Honest state of each section's data source, shown in the report
             * @default {}
             */
            data_states: {
                [key: string]: "ok" | "empty" | "integration_unconfigured" | "error" | "local_fixture" | "not_permitted";
            };
            /**
             * Failure Reason
             * @default
             */
            failure_reason: string;
            /**
             * Format
             * @enum {string}
             */
            format: "pdf" | "csv" | "json";
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Period End
             * Format: date-time
             */
            period_end: string;
            /**
             * Period Start
             * Format: date-time
             */
            period_start: string;
            /**
             * Sections
             * @default []
             */
            sections: components["schemas"]["ReportSection"][];
            /**
             * Sha256
             * @default null
             */
            sha256: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "queued" | "generating" | "ready" | "failed";
            type: components["schemas"]["ReportType"];
        };
        /**
         * ReportList
         * @description Phase 4: the organization's report history (newest first).
         */
        ReportList: {
            /** Items */
            items: components["schemas"]["ReportArtifact"][];
        };
        /** ReportRequest */
        ReportRequest: {
            /**
             * Format
             * @default pdf
             * @enum {string}
             */
            format: "pdf" | "csv" | "json";
            /**
             * Idempotency Key
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            idempotency_key: string;
            /**
             * Period End
             * Format: date-time
             */
            period_end: string;
            /**
             * Period Start
             * Format: date-time
             */
            period_start: string;
            type: components["schemas"]["ReportType"];
        };
        /** ReportSchedule */
        ReportSchedule: {
            /**
             * Active
             * @default true
             */
            active: boolean;
            /** Cron */
            cron: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Recipient User Ids */
            recipient_user_ids: string[];
            /**
             * Timezone
             * @default Africa/Lagos
             */
            timezone: string;
            type: components["schemas"]["ReportType"];
        };
        /** ReportSection */
        ReportSection: {
            /**
             * Data
             * @description Section figures; empty whenever state is not ok/local_fixture
             * @default {}
             */
            data: {
                [key: string]: unknown;
            };
            /** Key */
            key: string;
            /**
             * Note
             * @default
             */
            note: string;
            /**
             * State
             * @enum {string}
             */
            state: "ok" | "empty" | "integration_unconfigured" | "error" | "local_fixture" | "not_permitted";
            /** Title */
            title: string;
        };
        /**
         * ReportType
         * @enum {string}
         */
        ReportType: "vms_executive" | "vms_technical" | "soc_monthly" | "compliance_sca" | "email_security" | "cnii_sector" | "organization_summary" | "executive" | "secops" | "threat_intel" | "brand_protection" | "sla" | "audit";
        /** ResourceRef */
        ResourceRef: {
            /** Id */
            id: string;
            /** Type */
            type: string;
        };
        /** RestoreDrillRequest */
        RestoreDrillRequest: {
            /**
             * Backup Job Id
             * Format: uuid
             */
            backup_job_id: string;
            /**
             * Idempotency Key
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            idempotency_key: string;
            /**
             * Target
             * @description The only allowed target; restoring over live data is out of contract
             * @default disposable_instance
             * @constant
             */
            target: "disposable_instance";
        };
        /** RestoreDrillResult */
        RestoreDrillResult: {
            /**
             * Backup Job Id
             * Format: uuid
             */
            backup_job_id: string;
            /** Duration Seconds */
            duration_seconds: number;
            /**
             * Finished At
             * Format: date-time
             */
            finished_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Restored Tables */
            restored_tables: number;
            /** Row Count Checks Passed */
            row_count_checks_passed: boolean;
            /**
             * Status
             * @enum {string}
             */
            status: "succeeded" | "failed";
        };
        /**
         * RetentionDryRun
         * @description One scheduled, NON-destructive retention dry run: counts of rows that WOULD be eligible. Nothing was deleted.
         */
        RetentionDryRun: {
            /** Ai Usage Candidates */
            ai_usage_candidates: number;
            /** Ai Usage Days */
            ai_usage_days: number;
            /**
             * Duration Ms
             * @default null
             */
            duration_ms: number | null;
            /**
             * Error Code
             * @default null
             */
            error_code: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Indicator Candidates */
            indicator_candidates: number;
            /**
             * Indicator With Matches
             * @description Eligible indicators that also have matches (a purge would need a decision on these)
             */
            indicator_with_matches: number;
            /** Indicators Days */
            indicators_days: number;
            /**
             * Ran At
             * Format: date-time
             */
            ran_at: string;
            /**
             * Status
             * @enum {string}
             */
            status: "succeeded" | "failed";
        };
        /** RetentionRow */
        RetentionRow: {
            /** Dataset */
            dataset: string;
            /**
             * Newest
             * @default null
             */
            newest: string | null;
            /**
             * Oldest
             * @default null
             */
            oldest: string | null;
            /** Policy */
            policy: string;
            /** Rows */
            rows: number;
        };
        /**
         * RetentionStatus
         * @description `disabled` while every retention period is 0. `destructive_available` is always false in this release: no purge
         *     exists (DEC-12), whatever NOVRSOC_RETENTION_APPLY_ENABLED says.
         */
        RetentionStatus: {
            /** Ai Usage Days */
            ai_usage_days: number;
            /** Apply Requested */
            apply_requested: boolean;
            /**
             * Destructive Available
             * @default false
             */
            destructive_available: boolean;
            /**
             * History
             * @default []
             */
            history: components["schemas"]["RetentionDryRun"][];
            /** Indicators Days */
            indicators_days: number;
            /** Interval Hours */
            interval_hours: number;
            /**
             * Last Success At
             * @default null
             */
            last_success_at: string | null;
            /** @default null */
            latest: components["schemas"]["RetentionDryRun"] | null;
            /**
             * Organization Scope
             * @default active_organization
             * @constant
             */
            organization_scope: "active_organization";
            /**
             * State
             * @enum {string}
             */
            state: "disabled" | "never_run" | "ok" | "last_failed";
        };
        /** RetestRequest */
        RetestRequest: {
            /**
             * Note
             * @default
             */
            note: string;
        };
        /** RetryPolicy */
        RetryPolicy: {
            /**
             * Initial Backoff Seconds
             * @default 5
             */
            initial_backoff_seconds: number;
            /**
             * Max Attempts
             * @default 3
             */
            max_attempts: number;
            /**
             * Max Backoff Seconds
             * @default 300
             */
            max_backoff_seconds: number;
            /**
             * Retry On
             * @default [
             *       "timeout",
             *       "connector_unavailable"
             *     ]
             */
            retry_on: ("timeout" | "connector_unavailable" | "rate_limited")[];
        };
        /** RevisionList */
        RevisionList: {
            /** Items */
            items: components["schemas"]["RevisionView"][];
        };
        /** RevisionView */
        RevisionView: {
            /**
             * Action
             * @enum {string}
             */
            action: "created" | "updated" | "linked" | "unlinked" | "imported";
            /**
             * Changed At
             * Format: date-time
             */
            changed_at: string;
            /** Changed Label */
            changed_label: string;
            /** Content */
            content: {
                [key: string]: unknown;
            };
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Sha256 */
            sha256: string;
        };
        /** RiskAcceptanceDecision */
        RiskAcceptanceDecision: {
            /** Approve */
            approve: boolean;
            /** Note */
            note: string;
        };
        /** RiskAcceptanceRequest */
        RiskAcceptanceRequest: {
            /**
             * Compensating Controls
             * @default
             */
            compensating_controls: string;
            /** Justification */
            justification: string;
            /**
             * Valid Days
             * @default 90
             */
            valid_days: number;
        };
        /** RiskAcceptanceView */
        RiskAcceptanceView: {
            /**
             * Compensating Controls
             * @default
             */
            compensating_controls: string;
            /**
             * Decided At
             * @default null
             */
            decided_at: string | null;
            /**
             * Decided Label
             * @default
             */
            decided_label: string;
            /**
             * Decision Note
             * @default
             */
            decision_note: string;
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /**
             * Finding Id
             * Format: uuid
             */
            finding_id: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Justification */
            justification: string;
            /**
             * Requested At
             * Format: date-time
             */
            requested_at: string;
            /**
             * Requested Label
             * @default
             */
            requested_label: string;
            /**
             * State
             * @enum {string}
             */
            state: "pending" | "approved" | "rejected" | "expired" | "revoked";
        };
        /** RiskAssetRow */
        RiskAssetRow: {
            /**
             * Asset Id
             * @default null
             */
            asset_id: string | null;
            /**
             * Criticality
             * @default null
             */
            criticality: string | null;
            /**
             * Exposure
             * @default null
             */
            exposure: string | null;
            /** Kev */
            kev: number;
            /** Max Risk */
            max_risk: number;
            /** Name */
            name: string;
            /** Open Findings */
            open_findings: number;
            /** P1 */
            p1: number;
        };
        /** RiskExplanation */
        RiskExplanation: {
            /**
             * Applied
             * @description True when the stored score and priority already come from this formula
             * @default false
             */
            applied: boolean;
            /**
             * Asset Criticality
             * @default medium
             */
            asset_criticality: string;
            /** Base */
            base: number;
            /**
             * Cvss
             * @default null
             */
            cvss: number | null;
            /**
             * Epss
             * @default null
             */
            epss: number | null;
            /**
             * Exploitability
             * @default unknown
             * @enum {string}
             */
            exploitability: "exploited_in_the_wild" | "public_exploit" | "no_known_exploit" | "unknown";
            /**
             * Exposure
             * @default unknown
             */
            exposure: string;
            /** Factors */
            factors: components["schemas"]["RiskFactor"][];
            /** Formula Version */
            formula_version: string;
            /**
             * Kev
             * @default false
             */
            kev: boolean;
            /**
             * Missing
             * @default []
             */
            missing: string[];
            /**
             * Priority
             * @enum {string}
             */
            priority: "P1" | "P2" | "P3" | "P4";
            /** Score */
            score: number;
            /**
             * Stored Priority
             * @default P4
             * @enum {string}
             */
            stored_priority: "P1" | "P2" | "P3" | "P4";
            /**
             * Stored Score
             * @default 0
             */
            stored_score: number;
        };
        /** RiskFactor */
        RiskFactor: {
            /** Key */
            key: string;
            /** Label */
            label: string;
            /**
             * Note
             * @default
             */
            note: string;
            /** Points */
            points: number;
            /** Source */
            source: string;
            /** Value */
            value: string;
        };
        /**
         * RiskIntelOverview
         * @description The prioritization picture: stored risk, the explained (formula 2.0) risk of the findings that matter most, and how much of the
         *     intelligence the explanation needs is actually present.
         */
        RiskIntelOverview: {
            /** Applied */
            applied: boolean;
            /** By Stored Priority */
            by_stored_priority: {
                [key: string]: number;
            };
            /**
             * Caveats
             * @default []
             */
            caveats: string[];
            /** Cve Findings Open */
            cve_findings_open: number;
            /** Cve Findings With Intel */
            cve_findings_with_intel: number;
            /** Epss High Open */
            epss_high_open: number;
            /** Formula Version */
            formula_version: string;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Internet Facing Open */
            internet_facing_open: number;
            /** Kev Open */
            kev_open: number;
            /** Open Total */
            open_total: number;
            /** Top */
            top: components["schemas"]["RiskTopRow"][];
            /** Unexplained */
            unexplained: number;
        };
        /** RiskMover */
        RiskMover: {
            /**
             * Finding Id
             * Format: uuid
             */
            finding_id: string;
            /** From */
            from: string;
            /** New Score */
            new_score: number;
            /** Old Score */
            old_score: number;
            /** To */
            to: string;
        };
        /** RiskRefreshResult */
        RiskRefreshResult: {
            /** Explained */
            explained: number;
            /** Remaining */
            remaining: number;
        };
        /** RiskRunList */
        RiskRunList: {
            /** Items */
            items: components["schemas"]["RiskRunView"][];
        };
        /** RiskRunStart */
        RiskRunStart: {
            /**
             * Batch Size
             * @default 500
             */
            batch_size: number;
            /**
             * Confirm
             * @description Required for apply: states that the dry-run comparison was reviewed
             * @default false
             */
            confirm: boolean;
            /**
             * Mode
             * @enum {string}
             */
            mode: "dry_run" | "apply";
            /**
             * Note
             * @default
             */
            note: string;
        };
        /**
         * RiskRunSummary
         * @description The before and after comparison of a run: priorities before, priorities after, every transition and the largest movers.
         */
        RiskRunSummary: {
            /** After */
            after: {
                [key: string]: number;
            };
            /**
             * Based On
             * @default null
             */
            based_on: string | null;
            /** Batch Size */
            batch_size: number;
            /** Before */
            before: {
                [key: string]: number;
            };
            /** Changed */
            changed: number;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Created Label
             * @default
             */
            created_label: string;
            /**
             * Finished At
             * @default null
             */
            finished_at: string | null;
            /** Formula */
            formula: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Largest Movers */
            largest_movers: components["schemas"]["RiskMover"][];
            /**
             * Mode
             * @enum {string}
             */
            mode: "dry_run" | "apply";
            /**
             * Note
             * @default
             */
            note: string;
            /** Priority Changed */
            priority_changed: number;
            /**
             * Restored
             * @default null
             */
            restored: number | null;
            /** Scanned */
            scanned: number;
            /**
             * State
             * @enum {string}
             */
            state: "running" | "completed" | "failed" | "cancelled" | "restored";
            /** Transitions */
            transitions: components["schemas"]["RiskTransition"][];
        };
        /** RiskRunView */
        RiskRunView: {
            /**
             * Based On
             * @default null
             */
            based_on: string | null;
            /** Batch Size */
            batch_size: number;
            /** Changed */
            changed: number;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Created Label
             * @default
             */
            created_label: string;
            /**
             * Finished At
             * @default null
             */
            finished_at: string | null;
            /** Formula */
            formula: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Mode
             * @enum {string}
             */
            mode: "dry_run" | "apply";
            /**
             * Note
             * @default
             */
            note: string;
            /** Scanned */
            scanned: number;
            /**
             * State
             * @enum {string}
             */
            state: "running" | "completed" | "failed" | "cancelled" | "restored";
        };
        /**
         * RiskScore
         * @description Contextual 0-100 (legacy lib/riskScore.ts inputs). The formula version is part of the result.
         */
        RiskScore: {
            /** @default medium */
            criticality: components["schemas"]["Criticality"];
            /**
             * Cvss
             * @default null
             */
            cvss: number | null;
            /**
             * Epss
             * @default null
             */
            epss: number | null;
            /** @default unknown */
            exposure: components["schemas"]["Exposure"];
            /** Formula Version */
            formula_version: string;
            /**
             * Kev
             * @default false
             */
            kev: boolean;
            /** Score */
            score: number;
        };
        /** RiskTopRow */
        RiskTopRow: {
            /**
             * Asset Id
             * @default null
             */
            asset_id: string | null;
            /**
             * Epss
             * @default null
             */
            epss: number | null;
            /**
             * Explained Priority
             * @enum {string}
             */
            explained_priority: "P1" | "P2" | "P3" | "P4";
            /**
             * Exploitability
             * @enum {string}
             */
            exploitability: "exploited_in_the_wild" | "public_exploit" | "no_known_exploit" | "unknown";
            /** Factors */
            factors: string[];
            /**
             * Finding Id
             * Format: uuid
             */
            finding_id: string;
            /** Host */
            host: string;
            /** Kev */
            kev: boolean;
            /** Score */
            score: number;
            /**
             * Stored Priority
             * @enum {string}
             */
            stored_priority: "P1" | "P2" | "P3" | "P4";
            /** Title */
            title: string;
        };
        /** RiskTransition */
        RiskTransition: {
            /** Avg Score Change */
            avg_score_change: number;
            /** Count */
            count: number;
            /** From */
            from: string;
            /** To */
            to: string;
        };
        /** RuleCatalogue */
        RuleCatalogue: {
            /**
             * Expected Count
             * @description The number of operated rules the owner expects (16)
             */
            expected_count: number;
            /** Items */
            items: components["schemas"]["RulePolicyView"][];
            /** Message */
            message: string;
            /**
             * State
             * @enum {string}
             */
            state: "empty" | "incomplete" | "matches" | "discrepancy";
            /** Verified Active */
            verified_active: number;
        };
        /** RuleCount */
        RuleCount: {
            /** Count */
            count: number;
            /**
             * Description
             * @default
             */
            description: string;
            /** Rule Id */
            rule_id: string;
        };
        /**
         * RulePolicyUpsert
         * @description One NovrSOC-operated Wazuh rule. `verified` needs a verification reference: where the real rule definition was
         *     read (for example "Server 1 /var/ossec/etc/rules/local_rules.xml sha256:..."). Only verified, enabled rules act.
         */
        RulePolicyUpsert: {
            /**
             * Case Severity
             * @description Overrides the severity derived from the rule level
             * @default null
             */
            case_severity: ("low" | "medium" | "high" | "critical") | null;
            /**
             * Classification
             * @enum {string}
             */
            classification: "A" | "B" | "C";
            /**
             * Correlation Window Minutes
             * @default 1440
             */
            correlation_window_minutes: number;
            /**
             * Enabled
             * @default false
             */
            enabled: boolean;
            /**
             * Entity
             * @default endpoint
             * @enum {string}
             */
            entity: "endpoint" | "endpoint_source_ip" | "endpoint_user" | "source_ip" | "user";
            /** Incident Group */
            incident_group: string;
            /**
             * Notes
             * @default
             */
            notes: string;
            /**
             * Reopen Window Minutes
             * @default 4320
             */
            reopen_window_minutes: number;
            /**
             * Threshold Count
             * @default null
             */
            threshold_count: number | null;
            /**
             * Threshold Window Minutes
             * @default null
             */
            threshold_window_minutes: number | null;
            /** Title */
            title: string;
            /**
             * Verification Reference
             * @default
             */
            verification_reference: string;
            /**
             * Verified
             * @default false
             */
            verified: boolean;
        };
        /** RulePolicyView */
        RulePolicyView: {
            /**
             * Alerts 30D
             * @description Alerts of this rule in the active organization over 30 days
             * @default 0
             */
            alerts_30d: number;
            /**
             * Case Severity
             * @description Overrides the severity derived from the rule level
             * @default null
             */
            case_severity: ("low" | "medium" | "high" | "critical") | null;
            /**
             * Classification
             * @enum {string}
             */
            classification: "A" | "B" | "C";
            /**
             * Correlation Window Minutes
             * @default 1440
             */
            correlation_window_minutes: number;
            /**
             * Enabled
             * @default false
             */
            enabled: boolean;
            /**
             * Entity
             * @default endpoint
             * @enum {string}
             */
            entity: "endpoint" | "endpoint_source_ip" | "endpoint_user" | "source_ip" | "user";
            /** Incident Group */
            incident_group: string;
            /**
             * Notes
             * @default
             */
            notes: string;
            /**
             * Reopen Window Minutes
             * @default 4320
             */
            reopen_window_minutes: number;
            /** Rule Id */
            rule_id: string;
            /**
             * Threshold Count
             * @default null
             */
            threshold_count: number | null;
            /**
             * Threshold Window Minutes
             * @default null
             */
            threshold_window_minutes: number | null;
            /** Title */
            title: string;
            /**
             * Updated At
             * Format: date-time
             */
            updated_at: string;
            /**
             * Updated Label
             * @default
             */
            updated_label: string;
            /**
             * Verification Reference
             * @default
             */
            verification_reference: string;
            /**
             * Verified
             * @default false
             */
            verified: boolean;
        };
        /**
         * RunCreate
         * @description PlaybookExecutionRequest plus the human justification recorded on any approval it creates.
         */
        RunCreate: {
            /**
             * Case Id
             * Format: uuid
             */
            case_id: string;
            /**
             * Idempotency Key
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            idempotency_key: string;
            /** Justification */
            justification: string;
            /** @default dry_run */
            mode: components["schemas"]["ExecutionMode"];
            /**
             * Playbook Id
             * Format: uuid
             */
            playbook_id: string;
            /** Playbook Version */
            playbook_version: number;
        };
        /** RunList */
        RunList: {
            /** Items */
            items: components["schemas"]["RunView"][];
        };
        /**
         * RunState
         * @enum {string}
         */
        RunState: "pending" | "awaiting_approval" | "running" | "succeeded" | "failed" | "cancelled";
        /** RunView */
        RunView: {
            /**
             * Case Id
             * Format: uuid
             */
            case_id: string;
            /**
             * Confidence
             * @description Automatic runs: the detection confidence
             * @default null
             */
            confidence: number | null;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            mode: components["schemas"]["ExecutionMode"];
            /**
             * Origin
             * @default manual
             * @enum {string}
             */
            origin: "manual" | "automatic";
            /**
             * Playbook Id
             * Format: uuid
             */
            playbook_id: string;
            /** Playbook Name */
            playbook_name: string;
            /** Playbook Version */
            playbook_version: number;
            requested_by: components["schemas"]["ActorRef"];
            state: components["schemas"]["RunState"];
            /**
             * Steps
             * @default []
             */
            steps: components["schemas"]["StepView"][];
            /**
             * Trigger Alert Id
             * @default null
             */
            trigger_alert_id: string | null;
            /**
             * Updated At
             * Format: date-time
             */
            updated_at: string;
        };
        /** ScaCheckResult */
        ScaCheckResult: {
            /** Check Id */
            check_id: number;
            /**
             * Compliance
             * @description Framework -> control ids, e.g. {'cis': ['1.1.1'], 'pci_dss': ['2.2']}
             * @default {}
             */
            compliance: {
                [key: string]: string[];
            };
            /**
             * Rationale
             * @default
             */
            rationale: string;
            /**
             * Remediation
             * @default
             */
            remediation: string;
            result: components["schemas"]["ScaResult"];
            /** Title */
            title: string;
        };
        /**
         * ScaPolicyResult
         * @description One SCA policy evaluation for one endpoint (Wazuh /sca/{agent_id} + /sca/{agent_id}/checks/{policy}).
         */
        ScaPolicyResult: {
            /** Agent Id */
            agent_id: string;
            /**
             * Asset Id
             * Format: uuid
             */
            asset_id: string;
            /**
             * Checks
             * @default []
             */
            checks: components["schemas"]["ScaCheckResult"][];
            /** Failed */
            failed: number;
            /** Not Applicable */
            not_applicable: number;
            /** Passed */
            passed: number;
            /** Policy Id */
            policy_id: string;
            /** Policy Name */
            policy_name: string;
            /**
             * Scanned At
             * Format: date-time
             */
            scanned_at: string;
            /** Score Percent */
            score_percent: number;
        };
        /** ScaPolicySummaryView */
        ScaPolicySummaryView: {
            /** Failed */
            failed: number;
            /** Name */
            name: string;
            /** Not Applicable */
            not_applicable: number;
            /** Passed */
            passed: number;
            /** Policy Id */
            policy_id: string;
            /**
             * Scanned At
             * Format: date-time
             */
            scanned_at: string;
            /** Score Percent */
            score_percent: number;
        };
        /**
         * ScaResult
         * @enum {string}
         */
        ScaResult: "passed" | "failed" | "not_applicable";
        /** ScaSummary */
        ScaSummary: {
            /**
             * Policies
             * @default []
             */
            policies: components["schemas"]["ScaPolicySummaryView"][];
            source: components["schemas"]["ConnectorState"];
        };
        /**
         * ScanActivity
         * @enum {string}
         */
        ScanActivity: "discovery" | "ports" | "vuln_nuclei" | "vuln_openvas";
        /**
         * ScanAgreementAccept
         * @description Accept the organization scanning agreement (once per organization; vms:scope; audited).
         */
        ScanAgreementAccept: {
            /**
             * Accept
             * @description Explicit acceptance; must be true
             * @constant
             */
            accept: true;
            /** Email */
            email: string;
            /** Full Name */
            full_name: string;
            /**
             * Version
             * @description The agreement version that was shown; must be the current one
             */
            version: string;
        };
        /** ScanAgreementRecord */
        ScanAgreementRecord: {
            /**
             * Accepted At
             * Format: date-time
             */
            accepted_at: string;
            /** Email */
            email: string;
            /** Full Name */
            full_name: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Status
             * @enum {string}
             */
            status: "accepted" | "withdrawn";
            /** Version */
            version: string;
            /**
             * Withdrawn At
             * @default null
             */
            withdrawn_at: string | null;
        };
        /**
         * ScanAgreementView
         * @description The current agreement text, the acceptance in force (if any) and the history.
         */
        ScanAgreementView: {
            /** Accepted */
            accepted: boolean;
            /** @default null */
            current: components["schemas"]["ScanAgreementRecord"] | null;
            /** History */
            history: components["schemas"]["ScanAgreementRecord"][];
            /**
             * Outdated
             * @description An acceptance exists but for an older agreement version
             */
            outdated: boolean;
            /** Text */
            text: string;
            /** Title */
            title: string;
            /** Version */
            version: string;
        };
        /**
         * ScanClaimRequest
         * @description Optional body of a worker's claim: the activities its engine can run. Only a queued job of one of these activities
         *     is handed out, so a Greenbone worker never takes a port scan and an nmap worker never takes a vulnerability scan.
         *     Omitted (older workers): any activity, as before.
         */
        ScanClaimRequest: {
            /**
             * Activities
             * @default null
             */
            activities: components["schemas"]["ScanActivity"][] | null;
        };
        /**
         * ScanClaimResult
         * @description Answer to a worker's claim. `job` is present only when a job is handed out. In this release scanning is
         *     disabled by design, so the API answers `scanning_disabled` and never hands out a job.
         */
        ScanClaimResult: {
            /** @default null */
            job: components["schemas"]["ScanJobClaim"] | null;
            /**
             * Reason
             * @enum {string}
             */
            reason: "job" | "no_job" | "scanning_disabled" | "policy_disabled" | "outside_scan_window" | "concurrency_limit";
        };
        /**
         * ScanConnectivityAssignment
         * @description Tells a collector with SCAN_RELAY which APPROVED scan jobs it may relay. Derived from VMS scope approvals.
         */
        ScanConnectivityAssignment: {
            /**
             * Allowed Ports
             * @default []
             */
            allowed_ports: number[];
            /**
             * Assignment Id
             * Format: uuid
             */
            assignment_id: string;
            /**
             * Scan Job Id
             * Format: uuid
             */
            scan_job_id: string;
            /**
             * Scope Approval Id
             * Format: uuid
             */
            scope_approval_id: string;
            /** Targets */
            targets: components["schemas"]["SiteScopedAddress"][];
            /**
             * Window End
             * Format: date-time
             */
            window_end: string;
            /**
             * Window Start
             * Format: date-time
             */
            window_start: string;
        };
        /**
         * ScanJobClaim
         * @description Sent to the VMS worker on claim (atomic, FOR UPDATE SKIP LOCKED). Greenbone config names are worker-side.
         */
        ScanJobClaim: {
            activity: components["schemas"]["ScanActivity"];
            /**
             * Credential Id
             * @description Authenticated scan: fetch the credential for THIS job from /worker/jobs/{job_id}/credential (never stored by the worker)
             * @default null
             */
            credential_id: string | null;
            /**
             * Deadline At
             * Format: date-time
             */
            deadline_at: string;
            /**
             * Job Id
             * Format: uuid
             */
            job_id: string;
            /**
             * Max Rate Pps
             * @description The organization's scan-policy packet-rate ceiling; the worker never exceeds it (nor its own)
             * @default null
             */
            max_rate_pps: number | null;
            /** Max Runtime Seconds */
            max_runtime_seconds: number;
            /**
             * Profile
             * @description Selects the Greenbone scan configuration (discovery: hosts, ports and services; standard: Full and fast; full: Full and very deep)
             * @default standard
             * @enum {string}
             */
            profile: "discovery" | "standard" | "full";
            /**
             * Protected Networks
             * @description Never touched, whatever the targets say (scan policy)
             * @default []
             */
            protected_networks: string[];
            /** Targets */
            targets: components["schemas"]["ScopeEntry"][];
        };
        /**
         * ScanJobRequest
         * @description Human API (vms:scan). Refused unless every target is inside an active ScopeApproval allowing the activity.
         */
        ScanJobRequest: {
            activity: components["schemas"]["ScanActivity"];
            /**
             * Idempotency Key
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            idempotency_key: string;
            /**
             * Profile
             * @default standard
             * @enum {string}
             */
            profile: "discovery" | "standard" | "full";
            /**
             * Scope Approval Id
             * Format: uuid
             */
            scope_approval_id: string;
            /** Targets */
            targets: components["schemas"]["ScopeEntry"][];
        };
        /**
         * ScanPlan
         * @description What a request would do, resolved and checked, before anything is queued. `blockers` stop the request; `warnings` do not.
         */
        ScanPlan: {
            /** Blockers */
            blockers: string[];
            /** Estimated Targets */
            estimated_targets: number;
            /**
             * Profile
             * @enum {string}
             */
            profile: "quick_discovery" | "network_assessment" | "authenticated_assessment" | "deep_assessment" | "endpoint_intelligence" | "full_assessment";
            /** Runnable */
            runnable: boolean;
            /** Stages */
            stages: components["schemas"]["PlannedStage"][];
            /** Targets */
            targets: string[];
            /** Warnings */
            warnings: string[];
        };
        /** ScanPlanRequest */
        ScanPlanRequest: {
            /**
             * Credential Ids
             * @default []
             */
            credential_ids: string[];
            /**
             * Profile
             * @enum {string}
             */
            profile: "quick_discovery" | "network_assessment" | "authenticated_assessment" | "deep_assessment" | "endpoint_intelligence" | "full_assessment";
            /**
             * Scope Id
             * Format: uuid
             */
            scope_id: string;
            /** Targets */
            targets: string[];
        };
        /** ScanProfile */
        ScanProfile: {
            /** Available */
            available: boolean;
            /**
             * Key
             * @enum {string}
             */
            key: "quick_discovery" | "network_assessment" | "authenticated_assessment" | "deep_assessment" | "endpoint_intelligence" | "full_assessment";
            /** Label */
            label: string;
            /**
             * Needs Credential
             * @default false
             */
            needs_credential: boolean;
            /**
             * Sends Network Traffic
             * @default true
             */
            sends_network_traffic: boolean;
            /** Stages */
            stages: components["schemas"]["ProfileStage"][];
            /** Summary */
            summary: string;
            /**
             * Unavailable Reason
             * @default
             */
            unavailable_reason: string;
        };
        /** ScanProfileList */
        ScanProfileList: {
            /** Items */
            items: components["schemas"]["ScanProfile"][];
        };
        /**
         * ScanResultBatch
         * @description Worker -> API. No org field: the job (and so the organisation) comes from job_id + worker identity.
         */
        ScanResultBatch: {
            /**
             * Batch Id
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            batch_id: string;
            /**
             * Job Id
             * Format: uuid
             */
            job_id: string;
            /** Observations */
            observations: components["schemas"]["Observation"][];
            /**
             * Per Target Outcome
             * @default {}
             */
            per_target_outcome: {
                [key: string]: "completed" | "unreachable" | "refused_out_of_scope" | "failed" | "no_route";
            };
        };
        /** ScanRunCreate */
        ScanRunCreate: {
            /**
             * Credential Ids
             * @default []
             */
            credential_ids: string[];
            /**
             * Idempotency Key
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            idempotency_key: string;
            /**
             * Profile
             * @enum {string}
             */
            profile: "quick_discovery" | "network_assessment" | "authenticated_assessment" | "deep_assessment" | "endpoint_intelligence" | "full_assessment";
            /**
             * Scope Id
             * Format: uuid
             */
            scope_id: string;
            /** Targets */
            targets: string[];
        };
        /** ScanRunList */
        ScanRunList: {
            /** Items */
            items: components["schemas"]["ScanRunView"][];
        };
        /** ScanRunView */
        ScanRunView: {
            /**
             * Authenticated
             * @default false
             */
            authenticated: boolean;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Findings Found
             * @default 0
             */
            findings_found: number;
            /**
             * Finished At
             * @default null
             */
            finished_at: string | null;
            /**
             * Hosts Discovered
             * @default 0
             */
            hosts_discovered: number;
            /**
             * Profile
             * @enum {string}
             */
            profile: "quick_discovery" | "network_assessment" | "authenticated_assessment" | "deep_assessment" | "endpoint_intelligence" | "full_assessment";
            /**
             * Requested Label
             * @default
             */
            requested_label: string;
            /**
             * Run Id
             * Format: uuid
             */
            run_id: string;
            /**
             * Scope Id
             * Format: uuid
             */
            scope_id: string;
            /** Stages */
            stages: components["schemas"]["PlannedStage"][];
            /**
             * State
             * @enum {string}
             */
            state: "queued" | "running" | "completed" | "failed" | "cancelled" | "partial";
            /** Targets */
            targets: string[];
        };
        /** ScanStage */
        ScanStage: {
            /**
             * At
             * @default null
             */
            at: string | null;
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * Key
             * @enum {string}
             */
            key: "requested" | "authorized" | "queued" | "assigned" | "submitted" | "scanning" | "report_retrieved" | "results_persisted" | "finished";
            /** Label */
            label: string;
            /**
             * State
             * @enum {string}
             */
            state: "done" | "active" | "failed" | "skipped" | "pending";
        };
        /** ScanWindow */
        ScanWindow: {
            /** End Minute */
            end_minute: number;
            /** Start Minute */
            start_minute: number;
            /**
             * Timezone
             * @default Africa/Lagos
             */
            timezone: string;
            /** Weekday */
            weekday: number;
        };
        /** ScheduleCreate */
        ScheduleCreate: {
            /**
             * First Run At
             * @description Defaults to the next whole hour; must not be in the past
             * @default null
             */
            first_run_at: string | null;
            /**
             * Format
             * @default json
             * @enum {string}
             */
            format: "json" | "csv";
            /** Name */
            name: string;
            /**
             * Period Days
             * @default 30
             */
            period_days: number;
            /**
             * Recipients
             * @default []
             */
            recipients: components["schemas"]["RecipientIn"][];
            /**
             * Recurrence
             * @enum {string}
             */
            recurrence: "daily" | "weekly" | "monthly";
            type: components["schemas"]["ReportType"];
        };
        /** ScheduleList */
        ScheduleList: {
            /** Items */
            items: components["schemas"]["ScheduleView"][];
        };
        /** ScheduleUpdate */
        ScheduleUpdate: {
            /**
             * Enabled
             * @default null
             */
            enabled: boolean | null;
            /**
             * Format
             * @default null
             */
            format: ("json" | "csv") | null;
            /**
             * Name
             * @default null
             */
            name: string | null;
            /**
             * Period Days
             * @default null
             */
            period_days: number | null;
            /**
             * Recurrence
             * @default null
             */
            recurrence: ("daily" | "weekly" | "monthly") | null;
        };
        /** ScheduleView */
        ScheduleView: {
            /**
             * Consecutive Failures
             * @default 0
             */
            consecutive_failures: number;
            /**
             * Created Label
             * @default
             */
            created_label: string;
            /** Enabled */
            enabled: boolean;
            /** Format */
            format: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Error
             * @default
             */
            last_error: string;
            /**
             * Last Report Id
             * @default null
             */
            last_report_id: string | null;
            /**
             * Last Run At
             * @default null
             */
            last_run_at: string | null;
            /**
             * Last Status
             * @enum {string}
             */
            last_status: "never" | "generated" | "failed";
            /** Name */
            name: string;
            /**
             * Next Run At
             * Format: date-time
             */
            next_run_at: string;
            /** Period Days */
            period_days: number;
            /** Recipients */
            recipients: components["schemas"]["RecipientView"][];
            /**
             * Recurrence
             * @enum {string}
             */
            recurrence: "daily" | "weekly" | "monthly";
            /** Type */
            type: string;
        };
        /**
         * ScopeApproval
         * @description An organisation-approved scope (P27 model). OpenVAS is allowed only when listed here; never by env var.
         */
        ScopeApproval: {
            /** Allowed Activities */
            allowed_activities: components["schemas"]["ScanActivity"][];
            /**
             * Approved At
             * Format: date-time
             */
            approved_at: string;
            /**
             * Approved By
             * Format: uuid
             */
            approved_by: string;
            /** Authorization Reference */
            authorization_reference: string;
            /** Entries */
            entries: components["schemas"]["ScopeEntry"][];
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Revoked At
             * @default null
             */
            revoked_at: string | null;
            /**
             * Scan Windows
             * @default []
             */
            scan_windows: components["schemas"]["ScanWindow"][];
            /**
             * Valid Until
             * Format: date-time
             */
            valid_until: string;
        };
        /** ScopeEntry */
        ScopeEntry: {
            /**
             * Kind
             * @enum {string}
             */
            kind: "domain" | "ip" | "cidr" | "url";
            /**
             * Site Id
             * @description Required for private addresses and ranges
             * @default null
             */
            site_id: string | null;
            /** Value */
            value: string;
        };
        /** SecurityEvent */
        SecurityEvent: {
            /** Action */
            action: string;
            /**
             * Details
             * @default {}
             */
            details: {
                [key: string]: unknown;
            };
            /**
             * Ip
             * @default null
             */
            ip: string | null;
            /**
             * Occurred At
             * Format: date-time
             */
            occurred_at: string;
            /** Outcome */
            outcome: string;
        };
        /** SecurityHistory */
        SecurityHistory: {
            /** Items */
            items: components["schemas"]["SecurityEvent"][];
            /** Limit */
            limit: number;
        };
        /** ServiceIdentityCreate */
        ServiceIdentityCreate: {
            /**
             * Kind
             * @enum {string}
             */
            kind: "collector" | "vms_worker" | "forwarder" | "email_gateway" | "backup_agent" | "ti_feeder" | "network_connector";
            /** Name */
            name: string;
            /**
             * Scopes
             * @default []
             */
            scopes: string[];
            /**
             * Site Id
             * @default null
             */
            site_id: string | null;
        };
        /**
         * ServiceIdentityIssued
         * @description The credential (nsk_...) is shown ONCE, here; only its SHA-256 is stored.
         */
        ServiceIdentityIssued: {
            /** Credential */
            credential: string;
            identity: components["schemas"]["ServiceIdentityView"];
        };
        /** ServiceIdentityList */
        ServiceIdentityList: {
            /** Items */
            items: components["schemas"]["ServiceIdentityView"][];
        };
        /** ServiceIdentityView */
        ServiceIdentityView: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "collector" | "vms_worker" | "forwarder" | "email_gateway" | "backup_agent" | "ti_feeder" | "network_connector";
            /**
             * Last Used At
             * @default null
             */
            last_used_at: string | null;
            /** Name */
            name: string;
            /**
             * Revoked At
             * @default null
             */
            revoked_at: string | null;
            /** Scopes */
            scopes: string[];
            /**
             * Site Id
             * @default null
             */
            site_id: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "revoked";
        };
        /** ServiceList */
        ServiceList: {
            /**
             * By Product
             * @default {}
             */
            by_product: {
                [key: string]: number;
            };
            /** Items */
            items: components["schemas"]["ServiceRow"][];
        };
        /** ServiceRow */
        ServiceRow: {
            /**
             * Asset Id
             * Format: uuid
             */
            asset_id: string;
            /** Asset Name */
            asset_name: string;
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            /** Name */
            name: string;
            /** Port */
            port: number;
            /** Product */
            product: string;
            /** Protocol */
            protocol: string;
            /** Source */
            source: string;
            /** Version */
            version: string;
        };
        /**
         * ServiceState
         * @description Whether the private network service can provision connectors now (never claims more than it has verified).
         */
        ServiceState: {
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * State
             * @enum {string}
             */
            state: "ready" | "unconfigured" | "unavailable";
        };
        /** ServiceView */
        ServiceView: {
            /**
             * Banner
             * @default
             */
            banner: string;
            /**
             * Confidence
             * @enum {string}
             */
            confidence: "low" | "medium" | "high";
            /**
             * Evidence
             * @default
             */
            evidence: string;
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            /** Port */
            port: number;
            /**
             * Product
             * @default
             */
            product: string;
            /**
             * Protocol
             * @enum {string}
             */
            protocol: "tcp" | "udp";
            /**
             * Service
             * @default
             */
            service: string;
            /**
             * State
             * @enum {string}
             */
            state: "open" | "closed";
            /**
             * Version
             * @default
             */
            version: string;
        };
        /**
         * ServiceWhoAmI
         * @description GET /api/v1/service/whoami. Everything here comes from the identity record, nothing from the request.
         */
        ServiceWhoAmI: {
            /**
             * Identity Id
             * Format: uuid
             */
            identity_id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "collector" | "vms_worker" | "forwarder" | "email_gateway" | "backup_agent" | "ti_feeder" | "network_connector";
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
            /** Scopes */
            scopes: string[];
            /** Site Id */
            site_id: string | null;
        };
        /**
         * SessionInfo
         * @description GET /api/v1/auth/me. Permissions are those of the home role, applied to the active organisation.
         */
        SessionInfo: {
            active_org: components["schemas"]["OrgSummary"];
            /** Cross Org */
            cross_org: boolean;
            home_org: components["schemas"]["OrgSummary"];
            /** Memberships */
            memberships: components["schemas"]["MembershipSummary"][];
            /**
             * Password Change Required
             * @description The account still has a temporary password: every route except /auth/me, /auth/password and /auth/logout answers 403 password_change_required until it is changed
             * @default false
             */
            password_change_required: boolean;
            /** Permissions */
            permissions: string[];
            /**
             * Role
             * @enum {string}
             */
            role: "super_admin" | "soc_manager" | "analyst" | "executive" | "portal_user" | "client_admin";
            user: components["schemas"]["UserSummary"];
        };
        /** SessionList */
        SessionList: {
            /** Items */
            items: components["schemas"]["SessionView"][];
            /**
             * Note
             * @description What a session record holds. Device and address are not recorded, so none is shown.
             */
            note: string;
        };
        /** SessionView */
        SessionView: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Current
             * @description True for the session making this request
             */
            current: boolean;
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
        };
        /** SessionsRevoked */
        SessionsRevoked: {
            /** Revoked */
            revoked: number;
        };
        /**
         * Severity
         * @enum {string}
         */
        Severity: "info" | "low" | "medium" | "high" | "critical";
        /**
         * SeverityAssessment
         * @description Phase 5 (additive): the model's evidence-grounded view of an alert's severity. Advisory only: it never
         *     changes a stored severity; an analyst decides.
         */
        SeverityAssessment: {
            /**
             * Agrees With Stored
             * @default null
             */
            agrees_with_stored: boolean | null;
            /** Citation Ids */
            citation_ids: string[];
            /**
             * Proposed
             * @enum {string}
             */
            proposed: "critical" | "high" | "medium" | "low";
            /** Rationale */
            rationale: string;
            /**
             * Uncertainty
             * @enum {string}
             */
            uncertainty: "low" | "medium" | "high";
        };
        /** SiemCorrelation */
        SiemCorrelation: {
            /** Hours */
            hours: number;
            /**
             * Notes
             * @default []
             */
            notes: string[];
            /** One Address Many Hosts */
            one_address_many_hosts: components["schemas"]["SiemCorrelationGroup"][];
            /** One Host Many Rules */
            one_host_many_rules: components["schemas"]["SiemCorrelationGroup"][];
            /** Same Rule Many Hosts */
            same_rule_many_hosts: components["schemas"]["SiemCorrelationGroup"][];
        };
        /** SiemCorrelationGroup */
        SiemCorrelationGroup: {
            /** Alerts */
            alerts: number;
            /**
             * Distinct
             * @description Distinct hosts, rules or addresses involved
             */
            distinct: number;
            /**
             * First Seen
             * Format: date-time
             */
            first_seen: string;
            /** Key */
            key: string;
            /**
             * Label
             * @default
             */
            label: string;
            /**
             * Last Seen
             * Format: date-time
             */
            last_seen: string;
            /** Max Severity */
            max_severity: string;
        };
        /** SiemEvent */
        SiemEvent: {
            /**
             * Agent Name
             * @default
             */
            agent_name: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Log Source Id
             * @default null
             */
            log_source_id: string | null;
            /**
             * Mitre Techniques
             * @default []
             */
            mitre_techniques: string[];
            /**
             * Observed At
             * Format: date-time
             */
            observed_at: string;
            /**
             * Rule Description
             * @default
             */
            rule_description: string;
            /** Rule Id */
            rule_id: string;
            /** Rule Level */
            rule_level: number;
            /** Severity */
            severity: string;
            /**
             * Src Ip
             * @default null
             */
            src_ip: string | null;
            /** Status */
            status: string;
        };
        /** SiemEventDetail */
        SiemEventDetail: {
            /**
             * Agent Groups
             * @default []
             */
            agent_groups: string[];
            /**
             * Agent Id
             * @default
             */
            agent_id: string;
            /**
             * Agent Name
             * @default
             */
            agent_name: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Log Source Id
             * @default null
             */
            log_source_id: string | null;
            /**
             * Mitre Techniques
             * @default []
             */
            mitre_techniques: string[];
            /**
             * Observed At
             * Format: date-time
             */
            observed_at: string;
            /**
             * Raw
             * @default {}
             */
            raw: {
                [key: string]: unknown;
            };
            /**
             * Received At
             * Format: date-time
             */
            received_at: string;
            /**
             * Rule Description
             * @default
             */
            rule_description: string;
            /** Rule Id */
            rule_id: string;
            /** Rule Level */
            rule_level: number;
            /** Severity */
            severity: string;
            /**
             * Src Ip
             * @default null
             */
            src_ip: string | null;
            /** Status */
            status: string;
        };
        /** SiemEventPage */
        SiemEventPage: {
            /** Items */
            items: components["schemas"]["SiemEvent"][];
            /**
             * Next Cursor
             * @description Pass back as `cursor` for the next page; absent on the last page
             * @default null
             */
            next_cursor: string | null;
            /**
             * Scope
             * @default Stored alerts in this organization. Raw log search over the Wazuh indexer is not exposed here.
             */
            scope: string;
        };
        /** SiemRetention */
        SiemRetention: {
            /** Datasets */
            datasets: components["schemas"]["RetentionRow"][];
            /**
             * Notes
             * @default []
             */
            notes: string[];
            /**
             * Storage Bytes
             * @description Whole-table sizes across all organizations. Platform administrators only.
             * @default null
             */
            storage_bytes: {
                [key: string]: number;
            } | null;
        };
        /** SiemRule */
        SiemRule: {
            /**
             * Alerts
             * @description Stored alerts for this rule in the window
             */
            alerts: number;
            /** Classification */
            classification: string;
            /** Enabled */
            enabled: boolean;
            /** Incident Group */
            incident_group: string;
            /**
             * Last Seen
             * @default null
             */
            last_seen: string | null;
            /** Rule Id */
            rule_id: string;
            /**
             * Threshold Count
             * @default null
             */
            threshold_count: number | null;
            /**
             * Threshold Window Minutes
             * @default null
             */
            threshold_window_minutes: number | null;
            /** Title */
            title: string;
            /** Verified */
            verified: boolean;
        };
        /** SiemRuleList */
        SiemRuleList: {
            /** Days */
            days: number;
            /** Items */
            items: components["schemas"]["SiemRule"][];
            /**
             * Management
             * @default Policies are changed through the SOAR rules routes; this view is read-only.
             */
            management: string;
            /**
             * Unmanaged
             * @description Rules that fired in the window and have no detection policy
             */
            unmanaged: components["schemas"]["UnmanagedRule"][];
        };
        /** SiemSourceHealth */
        SiemSourceHealth: {
            /** Counts */
            counts: {
                [key: string]: number;
            };
            /**
             * Quietest Agents
             * @description Hosts with alerts in 30 days whose latest alert is oldest. Silence is not proof of failure: a quiet host may simply have nothing to report.
             */
            quietest_agents: components["schemas"]["AgentSilence"][];
            /** Sources */
            sources: components["schemas"]["SourceHealthRow"][];
            /**
             * Thresholds
             * @default healthy: event within 24 hours; stale: within 7 days; silent: older; never_seen: none recorded.
             */
            thresholds: string;
        };
        /** Site */
        Site: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Description */
            description: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Name */
            name: string;
            /** Network Cidrs */
            network_cidrs: string[];
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
        };
        /** SiteCreate */
        SiteCreate: {
            /**
             * Description
             * @default
             */
            description: string;
            /** Name */
            name: string;
            /**
             * Network Cidrs
             * @default []
             */
            network_cidrs: string[];
        };
        /** SiteList */
        SiteList: {
            /** Items */
            items: components["schemas"]["Site"][];
        };
        /**
         * SiteScopedAddress
         * @description An IP address is only meaningful inside a site: 10.0.0.5 at site A is not 10.0.0.5 at site B.
         */
        SiteScopedAddress: {
            /**
             * Hostname
             * @default null
             */
            hostname: string | null;
            /** Ip */
            ip: string;
            /**
             * Site Id
             * Format: uuid
             */
            site_id: string;
        };
        /** SlaPerformance */
        SlaPerformance: {
            /** Days */
            days: number;
            /**
             * Note
             * @default
             */
            note: string;
            /** Rows */
            rows: components["schemas"]["SlaPerformanceRow"][];
            /** Weekly */
            weekly: components["schemas"]["SlaWeek"][];
        };
        /** SlaPerformanceRow */
        SlaPerformanceRow: {
            /** Cases */
            cases: number;
            /**
             * Median Resolution Minutes
             * @default null
             */
            median_resolution_minutes: number | null;
            /**
             * Median Response Minutes
             * @default null
             */
            median_response_minutes: number | null;
            /** Resolution Breached */
            resolution_breached: number;
            /** Resolution Met */
            resolution_met: number;
            /** Response Breached */
            response_breached: number;
            /** Response Met */
            response_met: number;
            /**
             * Severity
             * @enum {string}
             */
            severity: "critical" | "high" | "medium" | "low";
            /** Without Policy */
            without_policy: number;
        };
        /** SlaPolicyInput */
        SlaPolicyInput: {
            /**
             * Escalate Before Minutes
             * @default 0
             */
            escalate_before_minutes: number;
            /**
             * Escalate To Role
             * @default soc_manager
             * @enum {string}
             */
            escalate_to_role: "soc_manager" | "super_admin";
            /** Resolution Minutes */
            resolution_minutes: number;
            /** Response Minutes */
            response_minutes: number;
            /**
             * Severity
             * @enum {string}
             */
            severity: "critical" | "high" | "medium" | "low";
        };
        /** SlaPolicyList */
        SlaPolicyList: {
            /** Items */
            items: components["schemas"]["SlaPolicyView"][];
        };
        /** SlaPolicySet */
        SlaPolicySet: {
            /** Policies */
            policies: components["schemas"]["SlaPolicyInput"][];
        };
        /** SlaPolicyView */
        SlaPolicyView: {
            /**
             * Escalate Before Minutes
             * @default 0
             */
            escalate_before_minutes: number;
            /**
             * Escalate To Role
             * @default soc_manager
             * @enum {string}
             */
            escalate_to_role: "soc_manager" | "super_admin";
            /** Resolution Minutes */
            resolution_minutes: number;
            /** Response Minutes */
            response_minutes: number;
            /**
             * Severity
             * @enum {string}
             */
            severity: "critical" | "high" | "medium" | "low";
            /**
             * Updated At
             * Format: date-time
             */
            updated_at: string;
        };
        /** SlaStatus */
        SlaStatus: {
            /**
             * Counts
             * @default {}
             */
            counts: {
                [key: string]: number;
            };
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Items */
            items: components["schemas"]["CaseSlaView"][];
            /** Policies Configured */
            policies_configured: number;
        };
        /** SlaWeek */
        SlaWeek: {
            /** Breached */
            breached: number;
            /** Met */
            met: number;
            /**
             * Week Start
             * Format: date
             */
            week_start: string;
        };
        /** SnapshotCreate */
        SnapshotCreate: {
            /**
             * Kind
             * @enum {string}
             */
            kind: "cvss" | "ioc";
            /**
             * Reason
             * @default
             */
            reason: string;
            /**
             * Subject
             * @description A CVE id, or an indicator id
             */
            subject: string;
        };
        /** SnapshotList */
        SnapshotList: {
            /** Items */
            items: components["schemas"]["SnapshotView"][];
        };
        /** SnapshotView */
        SnapshotView: {
            /**
             * Captured At
             * Format: date-time
             */
            captured_at: string;
            /** Captured Label */
            captured_label: string;
            /** Content */
            content: {
                [key: string]: unknown;
            };
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "cvss" | "ioc";
            /** Reason */
            reason: string;
            /** Sha256 */
            sha256: string;
            /** Subject */
            subject: string;
        };
        /** SoarAnalytics */
        SoarAnalytics: {
            /** Awaiting Approval */
            awaiting_approval: number;
            /**
             * Bucket
             * @enum {string}
             */
            bucket: "day" | "week";
            /** By Mode */
            by_mode: {
                [key: string]: number;
            };
            /** By State */
            by_state: {
                [key: string]: number;
            };
            /** Days */
            days: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /**
             * Median Elapsed Minutes
             * @description Median of updated_at - created_at over runs that reached succeeded or failed
             * @default null
             */
            median_elapsed_minutes: number | null;
            /**
             * Notes
             * @default []
             */
            notes: string[];
            /** Top Playbooks */
            top_playbooks: components["schemas"]["PlaybookCount"][];
            /** Total */
            total: number;
            /** Trend */
            trend: components["schemas"]["TrendBucket"][];
        };
        /**
         * SoarAuditEvent
         * @description Every state change of a run, approval or step is also an audit_events row with these actions.
         */
        SoarAuditEvent: {
            /**
             * Action
             * @enum {string}
             */
            action: "SOAR_RUN_REQUESTED" | "SOAR_RUN_STATE" | "SOAR_APPROVAL_REQUESTED" | "SOAR_APPROVAL_DECIDED" | "SOAR_STEP_EXECUTED" | "SOAR_STEP_RETRY_SCHEDULED" | "SOAR_LIVE_REFUSED" | "SOAR_AUTOMATION_CHANGED" | "SOAR_AUTOMATIC_RUN" | "SOAR_POLICY_AUTHORIZED" | "SOAR_AUTOMATIC_CASE";
            actor: components["schemas"]["ActorRef"];
            /** @default null */
            from_state: components["schemas"]["RunState"] | null;
            /**
             * Run Id
             * Format: uuid
             */
            run_id: string;
            /**
             * Step Key
             * @default null
             */
            step_key: string | null;
            /** @default null */
            to_state: components["schemas"]["RunState"] | null;
        };
        /**
         * SoarAutomationPolicy
         * @description Policy-driven orchestration of one organization. Off by default.
         *
         *     * `case_creation`: new alerts at or above `case_min_severity` open (or join) an automation case without a person.
         *     * `enabled`: approved playbook versions marked `automatic` start on matching new alerts.
         *     * `pre_authorized_actions`: consequential actions that may proceed WITHOUT a per-event human approval, and only when
         *       the detection confidence is at least `min_confidence`, the target comes from the alert's own evidence, its agent
         *       groups are authorized, it is not a protected target, and fewer than `max_dispatches_per_hour` automatic dispatches
         *       happened in the last hour. Each must also be in the policy's `allowed_actions`. Everything else waits for a person.
         *     * `protected_targets`: IP addresses or networks (CIDR), Wazuh agent ids and account names that no response action
         *       (automatic or approved) may ever target.
         */
        SoarAutomationPolicy: {
            /**
             * Case Creation
             * @default false
             */
            case_creation: boolean;
            /**
             * Case Min Severity
             * @default high
             * @enum {string}
             */
            case_min_severity: "low" | "medium" | "high" | "critical";
            /**
             * Enabled
             * @default false
             */
            enabled: boolean;
            /**
             * Managed Cases
             * @description MSSP managed cases: alerts of the VERIFIED NovrSOC rule catalogue open or update cases and start the standard playbook once per case lifecycle. case_creation / case_min_severity are no longer used
             * @default true
             */
            managed_cases: boolean;
            /**
             * Max Dispatches Per Hour
             * @default 20
             */
            max_dispatches_per_hour: number;
            /**
             * Min Confidence
             * @default 80
             */
            min_confidence: number;
            /**
             * Pre Authorized Actions
             * @default []
             */
            pre_authorized_actions: components["schemas"]["ActionType"][];
            /**
             * Protected Targets
             * @default []
             */
            protected_targets: string[];
        };
        /**
         * SoarOperations
         * @description The operations centre view. `ai_analysis` entries are analysis only; execution entries come from the engine.
         */
        SoarOperations: {
            /** Approved Playbooks */
            approved_playbooks: number;
            /**
             * Automatic Cases 24H
             * @default 0
             */
            automatic_cases_24h: number;
            /**
             * Automatic Runs 24H
             * @default 0
             */
            automatic_runs_24h: number;
            /**
             * Automation Enabled
             * @default false
             */
            automation_enabled: boolean;
            /** Awaiting Approval */
            awaiting_approval: number;
            /** Completed 24H */
            completed_24h: number;
            /** Dispatched Without Receipt */
            dispatched_without_receipt: number;
            /** Emergency Reason */
            emergency_reason: string;
            /** Emergency Stop */
            emergency_stop: boolean;
            /** Failed 24H */
            failed_24h: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /**
             * Human Intervention
             * @description Runs waiting for a person: approvals or re-dispatch
             */
            human_intervention: number;
            /** Live Enabled */
            live_enabled: boolean;
            /** Max Runs Per Hour */
            max_runs_per_hour: number;
            /** Pending Playbook Reviews */
            pending_playbook_reviews: number;
            /**
             * Policy Authorized 24H
             * @description Consequential steps dispatched under pre-authorization
             * @default 0
             */
            policy_authorized_24h: number;
            /** Refused 24H */
            refused_24h: number;
            /** Running */
            running: number;
            /** Runs Last Hour */
            runs_last_hour: number;
            /** Timeline */
            timeline: components["schemas"]["SoarTimelineEntry"][];
        };
        /** SoarPolicyUpdate */
        SoarPolicyUpdate: {
            /** Allowed Actions */
            allowed_actions: components["schemas"]["ActionType"][];
            /** Allowed Agent Groups */
            allowed_agent_groups: string[];
            /**
             * Approval Ttl Minutes
             * @default 60
             */
            approval_ttl_minutes: number;
            /**
             * @description Omitted: the automation policy is unchanged
             * @default null
             */
            automation: components["schemas"]["SoarAutomationPolicy"] | null;
            /**
             * Live Enabled
             * @default false
             */
            live_enabled: boolean;
            /**
             * Max Dispatch Attempts
             * @default 3
             */
            max_dispatch_attempts: number;
            /**
             * Max Runs Per Hour
             * @default 20
             */
            max_runs_per_hour: number;
        };
        /**
         * SoarPolicyView
         * @description The organization's response authorization. Empty allow-lists = nothing consequential may run.
         */
        SoarPolicyView: {
            /** Allowed Actions */
            allowed_actions: components["schemas"]["ActionType"][];
            /** Allowed Agent Groups */
            allowed_agent_groups: string[];
            /** Approval Ttl Minutes */
            approval_ttl_minutes: number;
            /** @description Policy-driven orchestration (off by default) */
            automation?: components["schemas"]["SoarAutomationPolicy"];
            /**
             * Automation Since
             * @description When automation was last switched on: only alerts received after this are ever acted on
             * @default null
             */
            automation_since: string | null;
            /**
             * Emergency At
             * @default null
             */
            emergency_at: string | null;
            /**
             * Emergency Reason
             * @default
             */
            emergency_reason: string;
            /**
             * Emergency Stop
             * @description Consolidation: when on, no run starts and nothing is dispatched
             * @default false
             */
            emergency_stop: boolean;
            /** Live Enabled */
            live_enabled: boolean;
            /**
             * Max Dispatch Attempts
             * @default 3
             */
            max_dispatch_attempts: number;
            /**
             * Max Runs Per Hour
             * @default 20
             */
            max_runs_per_hour: number;
            /**
             * Updated At
             * @default null
             */
            updated_at: string | null;
        };
        /** SoarTimelineEntry */
        SoarTimelineEntry: {
            /** Action */
            action: string;
            /** Actor Label */
            actor_label: string;
            /**
             * At
             * Format: date-time
             */
            at: string;
            /**
             * Category
             * @enum {string}
             */
            category: "execution" | "approval" | "policy" | "playbook" | "ai_analysis";
            /**
             * Outcome
             * @enum {string}
             */
            outcome: "success" | "denied" | "failure" | "pending" | "refused";
            /** Resource Id */
            resource_id: string;
            /** Summary */
            summary: string;
        };
        /** SourceDefinition */
        SourceDefinition: {
            /**
             * Allowed Senders
             * @description CIDRs within the collector's site allowed to send; empty = none
             * @default []
             */
            allowed_senders: string[];
            /**
             * Listen Port
             * @default null
             */
            listen_port: number | null;
            /**
             * Path
             * @default null
             */
            path: string | null;
            /**
             * Source Id
             * Format: uuid
             */
            source_id: string;
            /**
             * Type
             * @enum {string}
             */
            type: "syslog_udp" | "syslog_tcp" | "syslog_tls" | "file" | "windows_event";
        };
        /** SourceHealthBrief */
        SourceHealthBrief: {
            /** Key */
            key: string;
            /**
             * Last Success At
             * @default null
             */
            last_success_at: string | null;
            /**
             * State
             * @enum {string}
             */
            state: "healthy" | "stale" | "failed" | "disabled" | "gated";
            /** Title */
            title: string;
        };
        /** SourceHealthRow */
        SourceHealthRow: {
            /** Device Type */
            device_type: string;
            /** Enabled */
            enabled: boolean;
            /** Event Count */
            event_count: number;
            /**
             * Health
             * @enum {string}
             */
            health: "healthy" | "stale" | "silent" | "never_seen" | "disabled" | "retired";
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Kind */
            kind: string;
            /**
             * Last Event At
             * @default null
             */
            last_event_at: string | null;
            /** Name */
            name: string;
        };
        /** SourceList */
        SourceList: {
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Items */
            items: components["schemas"]["SourceView"][];
        };
        /** SourceRunsView */
        SourceRunsView: {
            /** Runs */
            runs: components["schemas"]["FeedRun"][];
            source: components["schemas"]["SourceView"];
        };
        /**
         * SourceUpsert
         * @description An intelligence source of the organization. Credentials are NEVER held here: `auth_ref` names where the runner finds
         *     them (a credential file name or a vault entry id), and the API refuses a value that looks like a secret.
         *     `config` holds non-secret settings only (collection id, API root, page size); secret-like keys are refused.
         */
        SourceUpsert: {
            /**
             * Auth Mode
             * @default none
             * @enum {string}
             */
            auth_mode: "none" | "api_key_file" | "basic_file" | "vault";
            /**
             * Auth Ref
             * @default
             */
            auth_ref: string;
            /**
             * Config
             * @default {}
             */
            config: {
                [key: string]: unknown;
            };
            /**
             * Enabled
             * @default false
             */
            enabled: boolean;
            /**
             * Kind
             * @enum {string}
             */
            kind: "indicators" | "cves" | "advisories" | "stix" | "mixed";
            /**
             * Licence Note
             * @default
             */
            licence_note: string;
            /** Name */
            name: string;
            /**
             * Poll Interval Minutes
             * @default 0
             */
            poll_interval_minutes: number;
            /**
             * Provider
             * @enum {string}
             */
            provider: "cisa_kev" | "first_epss" | "cisa_kev_epss" | "abusech_feodo" | "abusech_threatfox" | "abusech_urlhaus" | "nvd" | "taxii" | "misp" | "stix_upload" | "manual" | "other";
            /**
             * Runner
             * @enum {string}
             */
            runner: "edge_feeder" | "jobs_worker" | "manual";
            /**
             * Title
             * @default
             */
            title: string;
        };
        /** SourceView */
        SourceView: {
            /**
             * Advisories Total
             * @default 0
             */
            advisories_total: number;
            /**
             * Auth Mode
             * @default none
             * @enum {string}
             */
            auth_mode: "none" | "api_key_file" | "basic_file" | "vault";
            /**
             * Auth Ref
             * @default
             */
            auth_ref: string;
            /**
             * Config
             * @default {}
             */
            config: {
                [key: string]: unknown;
            };
            /**
             * Consecutive Failures
             * @default 0
             */
            consecutive_failures: number;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Credential Present
             * @description Never known to the API: the runner holds credentials
             * @default null
             */
            credential_present: boolean | null;
            /**
             * Cursor
             * @default {}
             */
            cursor: {
                [key: string]: unknown;
            };
            /**
             * Enabled
             * @default false
             */
            enabled: boolean;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Indicators Active
             * @default 0
             */
            indicators_active: number;
            /**
             * Indicators Total
             * @default 0
             */
            indicators_total: number;
            /**
             * Kind
             * @enum {string}
             */
            kind: "indicators" | "cves" | "advisories" | "stix" | "mixed";
            /**
             * Last Attempt At
             * @default null
             */
            last_attempt_at: string | null;
            /**
             * Last Error
             * @default
             */
            last_error: string;
            /**
             * Last Error Code
             * @default null
             */
            last_error_code: string | null;
            /**
             * Last Success At
             * @default null
             */
            last_success_at: string | null;
            /**
             * Licence Note
             * @default
             */
            licence_note: string;
            /** Name */
            name: string;
            /**
             * Poll Interval Minutes
             * @default 0
             */
            poll_interval_minutes: number;
            /**
             * Provider
             * @enum {string}
             */
            provider: "cisa_kev" | "first_epss" | "cisa_kev_epss" | "abusech_feodo" | "abusech_threatfox" | "abusech_urlhaus" | "nvd" | "taxii" | "misp" | "stix_upload" | "manual" | "other";
            /**
             * Registered By
             * @default
             */
            registered_by: string;
            /**
             * Retry Requested At
             * @default null
             */
            retry_requested_at: string | null;
            /**
             * Runner
             * @enum {string}
             */
            runner: "edge_feeder" | "jobs_worker" | "manual";
            /**
             * State
             * @enum {string}
             */
            state: "disabled" | "configuration_required" | "never_run" | "healthy" | "stale" | "failing";
            /** State Reason */
            state_reason: string;
            /**
             * Title
             * @default
             */
            title: string;
            /**
             * Updated At
             * Format: date-time
             */
            updated_at: string;
        };
        /** Statement */
        Statement: {
            /** Citation Ids */
            citation_ids: string[];
            /** Text */
            text: string;
        };
        /**
         * StatusFact
         * @description One endpoint status fact. Connectivity, the Wazuh service, the indexer, data freshness and the vulnerability assessment are
         *     separate facts with their own state; none is derived from another.
         */
        StatusFact: {
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * Key
             * @enum {string}
             */
            key: "endpoint_connectivity" | "wazuh_service" | "indexer_connectivity" | "manager_connectivity" | "data_freshness" | "assessment_state";
            /** Label */
            label: string;
            /**
             * Observed At
             * @default null
             */
            observed_at: string | null;
            /**
             * State
             * @enum {string}
             */
            state: "ok" | "warning" | "critical" | "unknown";
            /** Value */
            value: string;
        };
        /** StepView */
        StepView: {
            action: components["schemas"]["ActionType"];
            /**
             * Approval Id
             * @default null
             */
            approval_id: string | null;
            /**
             * Authorization
             * @description Who authorized a consequential step: a person, or the pre-authorization policy
             * @default null
             */
            authorization: ("human" | "policy") | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Message */
            message: string;
            /** @default null */
            receipt: components["schemas"]["ExecutionReceipt"] | null;
            /**
             * Request
             * @description The exact request body signed and sent to NovrSOAR (no secret is part of it)
             * @default null
             */
            request: {
                [key: string]: unknown;
            } | null;
            /**
             * Request Id
             * @default null
             */
            request_id: string | null;
            /**
             * State
             * @enum {string}
             */
            state: "pending" | "awaiting_approval" | "rejected" | "expired" | "dispatched" | "succeeded" | "failed" | "dry_run" | "skipped_not_configured" | "refused_by_policy" | "skipped_not_applicable";
            /** Step Key */
            step_key: string;
            /** Target */
            target: string | null;
        };
        /**
         * StixDerivedImport
         * @description Derive advisories (STIX `report`) or actor profiles (`intrusion-set`, `threat-actor`) from STIX objects already
         *     stored for the organization. `preview` changes nothing and returns what would happen.
         */
        StixDerivedImport: {
            /**
             * Preview
             * @default true
             */
            preview: boolean;
            /**
             * Source
             * @default null
             */
            source: string | null;
        };
        /** StixDerivedItem */
        StixDerivedItem: {
            /**
             * Action
             * @enum {string}
             */
            action: "create" | "update" | "unchanged" | "skip";
            /** Name */
            name: string;
            /**
             * Reason
             * @default
             */
            reason: string;
            /** Stix Id */
            stix_id: string;
        };
        /** StixDerivedResult */
        StixDerivedResult: {
            /**
             * Created
             * @default 0
             */
            created: number;
            /** Items */
            items: components["schemas"]["StixDerivedItem"][];
            /** Preview */
            preview: boolean;
            /**
             * Skipped
             * @default 0
             */
            skipped: number;
            /**
             * Updated
             * @default 0
             */
            updated: number;
        };
        /**
         * StixIngest
         * @description A STIX 2.1 bundle for the organization: uploaded by a user, or delivered by the Server 1 TAXII feeder (its
         *     organization-bound ti_feeder identity decides the organization; the body has none).
         */
        StixIngest: {
            /** Bundle */
            bundle: {
                [key: string]: unknown;
            };
            /**
             * Collection
             * @default
             */
            collection: string;
            /** Source */
            source: string;
        };
        /** StixIngestResult */
        StixIngestResult: {
            /** Indicators Imported */
            indicators_imported: number;
            /** Objects Received */
            objects_received: number;
            /** Objects Stored */
            objects_stored: number;
            /**
             * Rejected
             * @default []
             */
            rejected: string[];
            /** Relationships */
            relationships: number;
        };
        /** StoredAlert */
        StoredAlert: {
            /** Agent Id */
            agent_id: string;
            /** Agent Name */
            agent_name: string;
            /**
             * Asset Id
             * @description Consolidation: the canonical asset of the alert's agent
             * @default null
             */
            asset_id: string | null;
            /**
             * Assignee Id
             * @default null
             */
            assignee_id: string | null;
            /**
             * Assignee Label
             * @default null
             */
            assignee_label: string | null;
            /**
             * Case Id
             * @description The case this alert is linked to, if any (the most recently linked one when several)
             * @default null
             */
            case_id: string | null;
            /** External Id */
            external_id: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Log Source Id
             * @description The registered syslog or agentless source the alert came from (events of the Wazuh manager, agent 000), if any
             * @default null
             */
            log_source_id: string | null;
            /**
             * Log Source Name
             * @default null
             */
            log_source_name: string | null;
            /** Mitre Techniques */
            mitre_techniques: string[];
            /**
             * Observed At
             * Format: date-time
             */
            observed_at: string;
            /**
             * Received At
             * Format: date-time
             */
            received_at: string;
            /** Rule Description */
            rule_description: string;
            /** Rule Id */
            rule_id: string;
            /** Rule Level */
            rule_level: number;
            severity: components["schemas"]["Severity"];
            /**
             * Source
             * @description wazuh and local_fixture: detections; microsoft_graph and google_workspace: promoted Email Security events
             * @enum {string}
             */
            source: "wazuh" | "local_fixture" | "microsoft_graph" | "google_workspace";
            /** Src Ip */
            src_ip: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "new" | "acknowledged" | "in_progress" | "closed";
        };
        /** SubscriptionSet */
        SubscriptionSet: {
            /**
             * Notes
             * @default
             */
            notes: string;
            /**
             * Org Id
             * Format: uuid
             */
            org_id: string;
            /**
             * Plan Id
             * Format: uuid
             */
            plan_id: string;
            /**
             * Renews At
             * @default null
             */
            renews_at: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "trial" | "active" | "past_due" | "cancelled";
        };
        /** SuppressionCreate */
        SuppressionCreate: {
            /**
             * Agent Id
             * @default
             */
            agent_id: string;
            /**
             * Expires In Hours
             * @default 72
             */
            expires_in_hours: number;
            /** Reason */
            reason: string;
            /**
             * Rule Id
             * @default
             */
            rule_id: string;
            /**
             * Src Cidr
             * @default
             */
            src_cidr: string;
            /**
             * User Name
             * @default
             */
            user_name: string;
        };
        /** SuppressionList */
        SuppressionList: {
            /** Items */
            items: components["schemas"]["SuppressionView"][];
        };
        /** SuppressionView */
        SuppressionView: {
            /** Active */
            active: boolean;
            /** Agent Id */
            agent_id: string;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Created Label */
            created_label: string;
            /**
             * Expires At
             * Format: date-time
             */
            expires_at: string;
            /** Hits */
            hits: number;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Reason */
            reason: string;
            /**
             * Revoked At
             * @default null
             */
            revoked_at: string | null;
            /** Rule Id */
            rule_id: string;
            /**
             * Src Cidr
             * @default null
             */
            src_cidr: string | null;
            /** User Name */
            user_name: string;
        };
        /** SyncRunList */
        SyncRunList: {
            /** Items */
            items: components["schemas"]["SyncRunView"][];
        };
        /** SyncRunView */
        SyncRunView: {
            /** Conflicts */
            conflicts: number;
            /** Created */
            created: number;
            /** Detail */
            detail: string;
            /**
             * Duration Ms
             * @default null
             */
            duration_ms: number | null;
            /**
             * Finished At
             * @default null
             */
            finished_at: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Observed */
            observed: number;
            /**
             * Outcome
             * @enum {string}
             */
            outcome: "completed" | "source_unconfigured" | "source_unavailable" | "failed";
            /** Requested Label */
            requested_label: string;
            /** Source */
            source: string;
            /** Source State */
            source_state: string;
            /**
             * Started At
             * Format: date-time
             */
            started_at: string;
            /** Updated */
            updated: number;
        };
        /** SyslogTarget */
        SyslogTarget: {
            /**
             * Address
             * @default null
             */
            address: string | null;
            /** Port */
            port: number;
            /** Protocols */
            protocols: string[];
        };
        /**
         * TaskExecution
         * @description One step attempt, written by the SOAR worker (API reads). Unique (run_id, step_key, attempt).
         */
        TaskExecution: {
            action: components["schemas"]["ActionType"];
            /** Attempt */
            attempt: number;
            /**
             * Idempotency Key
             * @description Derived: <run idempotency key>:<step_key>; sent to connectors that support it
             */
            idempotency_key: string;
            mode: components["schemas"]["ExecutionMode"];
            /**
             * Run Id
             * Format: uuid
             */
            run_id: string;
            /**
             * Started At
             * Format: date-time
             */
            started_at: string;
            /** Step Key */
            step_key: string;
            /**
             * Target
             * @default null
             */
            target: string | null;
        };
        /** TeamCreate */
        TeamCreate: {
            /**
             * Description
             * @default
             */
            description: string;
            /** Name */
            name: string;
        };
        /** TeamList */
        TeamList: {
            /** Items */
            items: components["schemas"]["TeamView"][];
        };
        /** TeamMemberAdd */
        TeamMemberAdd: {
            /**
             * Team Role
             * @default member
             * @enum {string}
             */
            team_role: "lead" | "member";
            /**
             * User Id
             * Format: uuid
             */
            user_id: string;
        };
        /** TeamMemberView */
        TeamMemberView: {
            /** Email */
            email: string;
            /** Role */
            role: string;
            /**
             * Team Role
             * @enum {string}
             */
            team_role: "lead" | "member";
            /**
             * User Id
             * Format: uuid
             */
            user_id: string;
        };
        /**
         * TeamPresence
         * @description The active organization's people: active members by role and, when presence is tracked, how many sent a
         *     heartbeat from an open NovrSOC tab within `online_window_minutes`. `presence_tracked` is false until anybody has
         *     ever sent a heartbeat for this organization: then `online` is unknown, never zero by assumption.
         */
        TeamPresence: {
            /**
             * Assigned Staff
             * @description Active NovrSOC staff assigned to work this organization
             */
            assigned_staff: number;
            /** By Role */
            by_role: components["schemas"]["TeamRoleCount"][];
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /**
             * Members
             * @description Active people whose home is this organization
             */
            members: number;
            /**
             * Online
             * @default null
             */
            online: number | null;
            /**
             * Online Window Minutes
             * @default 2
             */
            online_window_minutes: number;
            /** Presence Tracked */
            presence_tracked: boolean;
        };
        /** TeamRoleCount */
        TeamRoleCount: {
            /** Members */
            members: number;
            /**
             * Online
             * @description Unknown (null) while presence is not tracked
             * @default null
             */
            online: number | null;
            /** Role */
            role: string;
        };
        /** TeamView */
        TeamView: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Description */
            description: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Members */
            members: components["schemas"]["TeamMemberView"][];
            /** Name */
            name: string;
        };
        /** TechnicalLayer */
        TechnicalLayer: {
            /** Authenticated Confirmation */
            authenticated_confirmation: boolean;
            /** Check Ids */
            check_ids: string[];
            /** Cves */
            cves: string[];
            /** Detection State */
            detection_state: string;
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            /** Occurrences */
            occurrences: number;
            /**
             * Port
             * @default null
             */
            port: number | null;
            /**
             * Protocol
             * @default null
             */
            protocol: string | null;
            /** Sources */
            sources: string[];
        };
        /** TelemetryAck */
        TelemetryAck: {
            /** Accepted */
            accepted: number;
            /** Batch Id */
            batch_id: string;
            /** Duplicates */
            duplicates: number;
            /**
             * Durable
             * @description An ack is only sent once the batch is durably stored
             * @default true
             * @constant
             */
            durable: true;
            /**
             * Quarantined
             * @description Stored but not attributable (e.g. sender outside the site's networks)
             */
            quarantined: number;
            /** Rejected */
            rejected: number;
        };
        /** TelemetryBatch */
        TelemetryBatch: {
            /**
             * Batch Id
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            batch_id: string;
            /** Events */
            events: components["schemas"]["TelemetryEvent"][];
            /**
             * Sent At
             * Format: date-time
             */
            sent_at: string;
        };
        /** TelemetryEvent */
        TelemetryEvent: {
            /**
             * Event Id
             * @description Collector-unique id; dedupe key with the identity
             */
            event_id: string;
            /**
             * Format
             * @enum {string}
             */
            format: "syslog_rfc5424" | "syslog_rfc3164" | "cef" | "leef" | "json" | "windows_xml";
            /**
             * Observed At
             * Format: date-time
             */
            observed_at: string;
            /**
             * Raw
             * @description Raw event, capped at 32 KB (legacy ingest cap)
             */
            raw: string;
            sender: components["schemas"]["SiteScopedAddress"];
            /**
             * Source Id
             * Format: uuid
             */
            source_id: string;
        };
        /** TenantOnboarding */
        TenantOnboarding: {
            agent_group: components["schemas"]["AgentGroupView"];
            agents: components["schemas"]["OnboardingAgents"];
            /** @default null */
            asset_sync: components["schemas"]["AssetSyncStatus"] | null;
            /** Completed */
            completed: number;
            /** @default null */
            enrollment: components["schemas"]["AgentEnrollmentStatus"] | null;
            /** Installer Available */
            installer_available: boolean;
            /**
             * Installer Reason
             * @default
             */
            installer_reason: string;
            organization: components["schemas"]["PortalOrg"];
            /**
             * Portal Url
             * @default null
             */
            portal_url: string | null;
            sources: components["schemas"]["OnboardingSources"];
            /** Steps */
            steps: components["schemas"]["OnboardingStep"][];
            syslog: components["schemas"]["SyslogTarget"];
            telemetry: components["schemas"]["OnboardingTelemetry"];
            /** Total */
            total: number;
        };
        /**
         * ThreatActorCreate
         * @description An actor profile. `verified` needs at least one cited source; `unknown` attribution carries confidence 0.
         *     Nothing is pre-loaded; NovrSOC never names an actor on its own.
         */
        ThreatActorCreate: {
            /**
             * Aliases
             * @default []
             */
            aliases: string[];
            /**
             * Attribution
             * @enum {string}
             */
            attribution: "verified" | "suspected" | "unknown";
            /**
             * Confidence
             * @default 0
             */
            confidence: number;
            /**
             * Description
             * @default
             */
            description: string;
            /**
             * First Seen
             * @default null
             */
            first_seen: string | null;
            /**
             * Last Seen
             * @default null
             */
            last_seen: string | null;
            /**
             * Motivations
             * @default []
             */
            motivations: string[];
            /** Name */
            name: string;
            /**
             * Shared
             * @description MSSP: a profile of the NovrSOC platform organization made readable (never writable) by every client organization
             * @default false
             */
            shared: boolean;
            /**
             * Sources
             * @default []
             */
            sources: components["schemas"]["ActorSource"][];
            /**
             * Target Regions
             * @default []
             */
            target_regions: string[];
            /**
             * Target Sectors
             * @default []
             */
            target_sectors: string[];
            /**
             * Techniques
             * @default []
             */
            techniques: string[];
        };
        /** ThreatActorList */
        ThreatActorList: {
            /** Items */
            items: components["schemas"]["ThreatActorView"][];
        };
        /** ThreatActorView */
        ThreatActorView: {
            /**
             * Aliases
             * @default []
             */
            aliases: string[];
            /**
             * Attribution
             * @enum {string}
             */
            attribution: "verified" | "suspected" | "unknown";
            /**
             * Central
             * @description Maintained centrally by NovrSOC operators (read-only here)
             * @default false
             */
            central: boolean;
            /**
             * Confidence
             * @default 0
             */
            confidence: number;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Created Label */
            created_label: string;
            /**
             * Description
             * @default
             */
            description: string;
            /**
             * First Seen
             * @default null
             */
            first_seen: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Seen
             * @default null
             */
            last_seen: string | null;
            /**
             * Links
             * @default []
             */
            links: components["schemas"]["ActorLinkView"][];
            /**
             * Motivations
             * @default []
             */
            motivations: string[];
            /** Name */
            name: string;
            /**
             * Observed In Organization
             * @description True only when a VERIFIED link ties the actor to this organization's own records
             * @default false
             */
            observed_in_organization: boolean;
            /**
             * Shared
             * @description MSSP: a profile of the NovrSOC platform organization made readable (never writable) by every client organization
             * @default false
             */
            shared: boolean;
            /**
             * Sources
             * @default []
             */
            sources: components["schemas"]["ActorSource"][];
            /**
             * Target Regions
             * @default []
             */
            target_regions: string[];
            /**
             * Target Sectors
             * @default []
             */
            target_sectors: string[];
            /**
             * Techniques
             * @default []
             */
            techniques: string[];
            /**
             * Updated At
             * Format: date-time
             */
            updated_at: string;
        };
        /** ThreatMatchList */
        ThreatMatchList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["ThreatMatchView"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Sources Connected */
            sources_connected: boolean;
            /** Total */
            total: number;
        };
        /** ThreatMatchUpdate */
        ThreatMatchUpdate: {
            /**
             * Reason
             * @default
             */
            reason: string;
            /**
             * State
             * @enum {string}
             */
            state: "investigating" | "dismissed";
        };
        /** ThreatMatchView */
        ThreatMatchView: {
            /** Asset Ref */
            asset_ref: string;
            /** Event Ref */
            event_ref: string;
            /**
             * Freshness
             * @enum {string}
             */
            freshness: "current" | "stale";
            /** Id */
            id: string;
            /**
             * Indicator Type
             * @enum {string}
             */
            indicator_type: "ip" | "domain" | "hash" | "url";
            /** Indicator Value */
            indicator_value: string;
            /**
             * Observed At
             * Format: date-time
             */
            observed_at: string;
            /**
             * Priority
             * @enum {string}
             */
            priority: "P1" | "P2" | "P3" | "review";
            /** Priority Rule */
            priority_rule: string;
            /**
             * Reason
             * @default
             */
            reason: string;
            /**
             * State
             * @enum {string}
             */
            state: "open" | "investigating" | "dismissed";
        };
        /** ThreatOverview */
        ThreatOverview: {
            /** Alerts In Cases */
            alerts_in_cases: number;
            /** By Day */
            by_day: components["schemas"]["DayPoint"][];
            /** By Severity */
            by_severity: components["schemas"]["CountPoint"][];
            /** Cases Opened */
            cases_opened: number;
            /** Correlated Sources */
            correlated_sources: components["schemas"]["CorrelatedSource"][];
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Limitations */
            limitations: string[];
            /** Period Days */
            period_days: number;
            /** Previous Total */
            previous_total: number;
            /** Quarantined */
            quarantined: number;
            /** Recurring */
            recurring: components["schemas"]["RecurringBehavior"][];
            /** Suspicious Indicators */
            suspicious_indicators: components["schemas"]["CountPoint"][];
            /** Ti Matches */
            ti_matches: number;
            /** Ti Matches Confirmed */
            ti_matches_confirmed: number;
            /** Top Endpoints */
            top_endpoints: components["schemas"]["CountPoint"][];
            /** Top Mitre */
            top_mitre: components["schemas"]["CountPoint"][];
            /** Top Rules */
            top_rules: components["schemas"]["CountPoint"][];
            /** Total */
            total: number;
            /**
             * Trend
             * @enum {string}
             */
            trend: "rising" | "falling" | "stable" | "no_data";
        };
        /** TimelineEvent */
        TimelineEvent: {
            /**
             * Actor
             * @default
             */
            actor: string;
            /**
             * At
             * Format: date-time
             */
            at: string;
            /**
             * Detail
             * @default
             */
            detail: string;
            /** Kind */
            kind: string;
        };
        /** Timestamped */
        Timestamped: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
        };
        /**
         * Tlp
         * @enum {string}
         */
        Tlp: "clear" | "green" | "amber" | "amber_strict" | "red";
        /** TrendBucket */
        TrendBucket: {
            /**
             * Period Start
             * Format: date
             */
            period_start: string;
            /** Values */
            values: {
                [key: string]: number;
            };
        };
        /** TrendPoint */
        TrendPoint: {
            /**
             * Period Start
             * Format: date
             */
            period_start: string;
            /** Values */
            values: {
                [key: string]: number;
            };
        };
        /** TrendsView */
        TrendsView: {
            /** Additions Total */
            additions_total: number;
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Points */
            points: components["schemas"]["CtiTrendPoint"][];
            /** Previous */
            previous: components["schemas"]["CtiTrendPoint"][];
            /** Previous Additions Total */
            previous_additions_total: number;
            /** Window Days */
            window_days: number;
        };
        /** UnmanagedRule */
        UnmanagedRule: {
            /** Alerts */
            alerts: number;
            /**
             * Description
             * @default
             */
            description: string;
            /** Rule Id */
            rule_id: string;
        };
        /**
         * UsageEvent
         * @description One per gateway request (allowed or rejected). Prompt and output TEXT are never stored here;
         *     a SHA-256 of the prompt allows correlation without retaining content.
         */
        UsageEvent: {
            /**
             * Completion Tokens
             * @default 0
             */
            completion_tokens: number;
            /**
             * Key Id
             * @default null
             */
            key_id: string | null;
            lane: components["schemas"]["Lane"];
            /**
             * Latency Ms
             * @default 0
             */
            latency_ms: number;
            /** Model */
            model: string;
            /**
             * Occurred At
             * Format: date-time
             */
            occurred_at: string;
            /**
             * Org Id
             * @default null
             */
            org_id: string | null;
            /**
             * Outcome
             * @enum {string}
             */
            outcome: "ok" | "rejected" | "timeout" | "backend_error";
            /**
             * Prompt Sha256
             * @default null
             */
            prompt_sha256: string | null;
            /**
             * Prompt Tokens
             * @default 0
             */
            prompt_tokens: number;
            /** @default null */
            reject_reason: components["schemas"]["RejectReason"] | null;
            /** Request Id */
            request_id: string;
            /**
             * User Id
             * @default null
             */
            user_id: string | null;
        };
        /** UserRef */
        UserRef: {
            /** Email */
            email: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Role */
            role: string;
        };
        /** UserSearchList */
        UserSearchList: {
            /** Items */
            items: components["schemas"]["UserSearchResult"][];
        };
        /** UserSearchResult */
        UserSearchResult: {
            /** Display Name */
            display_name: string;
            /** Email */
            email: string;
            /**
             * Home Org Id
             * @default null
             */
            home_org_id: string | null;
            /**
             * Home Org Name
             * @default null
             */
            home_org_name: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Memberships
             * @default []
             */
            memberships: components["schemas"]["MembershipView"][];
            /**
             * Role
             * @default null
             */
            role: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "disabled";
        };
        /** UserStatusUpdate */
        UserStatusUpdate: {
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "disabled";
        };
        /** UserSummary */
        UserSummary: {
            /** Display Name */
            display_name: string;
            /** Email */
            email: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
        };
        /** VendorItem */
        VendorItem: {
            /** Cves */
            cves: number;
            /** Products */
            products: number;
            /** Vendor */
            vendor: string;
        };
        /** VendorList */
        VendorList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["VendorItem"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /**
         * VerificationRecord
         * @description Verification history entry: only a completed, in-scope scan job may verify or reopen a finding.
         */
        VerificationRecord: {
            /**
             * Checked At
             * Format: date-time
             */
            checked_at: string;
            /**
             * Evidence Ref
             * @default null
             */
            evidence_ref: string | null;
            /**
             * Finding Id
             * Format: uuid
             */
            finding_id: string;
            /**
             * Result
             * @enum {string}
             */
            result: "verified_fixed" | "still_present" | "inconclusive";
            /**
             * Scan Job Id
             * Format: uuid
             */
            scan_job_id: string;
        };
        /** VerificationRequestView */
        VerificationRequestView: {
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Note */
            note: string;
            /** Requested Label */
            requested_label: string;
            /**
             * Scan Job Id
             * @default null
             */
            scan_job_id: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "scan_requested" | "blocked_scanning_disabled" | "blocked_no_scope" | "verified" | "still_present" | "cancelled" | "awaiting_reassessment" | "source_unavailable";
            /**
             * Updated At
             * Format: date-time
             */
            updated_at: string;
        };
        /** VerifyHost */
        VerifyHost: {
            /** Port */
            port: number;
            /** Target */
            target: string;
        };
        /** VlmAuditList */
        VlmAuditList: {
            /** Items */
            items: components["schemas"]["VlmAuditRow"][];
            /** Total */
            total: number;
        };
        /** VlmAuditRow */
        VlmAuditRow: {
            /** Action */
            action: string;
            /** Actor */
            actor: string;
            /**
             * At
             * Format: date-time
             */
            at: string;
            /** Outcome */
            outcome: string;
            /** Resource Id */
            resource_id: string;
            /** Resource Type */
            resource_type: string;
        };
        /** VlmFindingDetail */
        VlmFindingDetail: {
            /** @default null */
            acceptance: components["schemas"]["RiskAcceptanceView"] | null;
            /**
             * Approval State
             * @default not_required
             */
            approval_state: string;
            /**
             * Asset Id
             * @default null
             */
            asset_id: string | null;
            /**
             * Asset Name
             * @default
             */
            asset_name: string;
            /**
             * Due At
             * @default null
             */
            due_at: string | null;
            /** Evidence */
            evidence: components["schemas"]["novrsoc_contracts__v1__vlm__EvidenceView"][];
            /** Host */
            host: string;
            human: components["schemas"]["HumanLayer"];
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Owner Label
             * @default
             */
            owner_label: string;
            /**
             * Priority
             * @enum {string}
             */
            priority: "P1" | "P2" | "P3" | "P4";
            risk: components["schemas"]["RiskExplanation"];
            /** Severity */
            severity: string;
            /** Status */
            status: string;
            /**
             * Task Id
             * @default null
             */
            task_id: string | null;
            technical: components["schemas"]["TechnicalLayer"];
            /** Timeline */
            timeline: components["schemas"]["TimelineEvent"][];
            /** Title */
            title: string;
        };
        /** VlmOverview */
        VlmOverview: {
            /**
             * Caveats
             * @default []
             */
            caveats: string[];
            /** Discovered Pending Authorization */
            discovered_pending_authorization: number;
            /** Engines Ready */
            engines_ready: number;
            /** Engines Total */
            engines_total: number;
            /** Exploited */
            exploited: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Kev Open */
            kev_open: number;
            /**
             * Last Scan At
             * @default null
             */
            last_scan_at: string | null;
            /** Open By Priority */
            open_by_priority: {
                [key: string]: number;
            };
            /** Overdue */
            overdue: number;
            /** Pending Acceptances */
            pending_acceptances: number;
            /** Pending Approvals */
            pending_approvals: number;
            /**
             * Scanning
             * @enum {string}
             */
            scanning: "enabled" | "disabled";
            /** Stages */
            stages: components["schemas"]["LifecycleStage"][];
        };
        /** VlmReport */
        VlmReport: {
            /**
             * Caveats
             * @default []
             */
            caveats: string[];
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Sections */
            sections: components["schemas"]["VlmReportSection"][];
            /** Window Days */
            window_days: number;
        };
        /** VlmReportSection */
        VlmReportSection: {
            /** Key */
            key: string;
            /** Rows */
            rows: {
                [key: string]: string | number | null;
            }[];
            /** Title */
            title: string;
        };
        /**
         * VmsAssessmentCreate
         * @description Run a network assessment: choose assets and/or addresses; the platform picks the safe default profile.
         */
        VmsAssessmentCreate: {
            /**
             * Asset Ids
             * @default []
             */
            asset_ids: string[];
            /**
             * Idempotency Key
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            idempotency_key: string;
            /**
             * Profile
             * @default standard
             * @enum {string}
             */
            profile: "discovery" | "standard" | "full";
            /**
             * Targets
             * @default []
             */
            targets: string[];
        };
        /** VmsAssessmentRefusal */
        VmsAssessmentRefusal: {
            /** Reason */
            reason: string;
            /** Target */
            target: string;
        };
        /** VmsAssessmentResult */
        VmsAssessmentResult: {
            /**
             * Refused
             * @default []
             */
            refused: components["schemas"]["VmsAssessmentRefusal"][];
            /** Scans */
            scans: components["schemas"]["VmsScanView"][];
        };
        /**
         * VmsAuthorizationGrant
         * @description The organization's ONE standing scanning authorization (vms:scope; audited). It attests that the organization owns or may scan
         *     its private networks; protected networks, rate and target limits, scan windows and the audit trail remain in force.
         */
        VmsAuthorizationGrant: {
            /** Authorization Reference */
            authorization_reference: string;
            /**
             * Confirm Ownership
             * @description Explicit attestation of ownership; must be true
             * @constant
             */
            confirm_ownership: true;
            /**
             * Valid Days
             * @default 365
             */
            valid_days: number;
        };
        /** VmsEnrollmentEvaluation */
        VmsEnrollmentEvaluation: {
            /** By Status */
            by_status: {
                [key: string]: number;
            };
            /** Evaluated */
            evaluated: number;
            /**
             * Scans Queued
             * @default 0
             */
            scans_queued: number;
        };
        /** VmsEnrollmentExclusion */
        VmsEnrollmentExclusion: {
            /** Excluded */
            excluded: boolean;
            /** Reason */
            reason: string;
        };
        /** VmsEnrollmentList */
        VmsEnrollmentList: {
            /** By Status */
            by_status: {
                [key: string]: number;
            };
            /**
             * Evaluated At
             * @default null
             */
            evaluated_at: string | null;
            /** Items */
            items: components["schemas"]["VmsEnrollmentView"][];
        };
        /** VmsEnrollmentView */
        VmsEnrollmentView: {
            /**
             * Address
             * @default null
             */
            address: string | null;
            /**
             * Asset Id
             * Format: uuid
             */
            asset_id: string;
            /** Asset Name */
            asset_name: string;
            /**
             * Evaluated At
             * Format: date-time
             */
            evaluated_at: string;
            /**
             * Hostname
             * @default null
             */
            hostname: string | null;
            /**
             * Last Job Id
             * @default null
             */
            last_job_id: string | null;
            /**
             * Last Scanned At
             * @default null
             */
            last_scanned_at: string | null;
            /**
             * Open Findings
             * @default 0
             */
            open_findings: number;
            /** Reason */
            reason: string;
            /**
             * Scope Id
             * @default null
             */
            scope_id: string | null;
            /**
             * Scope Value
             * @default null
             */
            scope_value: string | null;
            /**
             * Sources
             * @default []
             */
            sources: string[];
            /**
             * Status
             * @enum {string}
             */
            status: "enrolled" | "eligible" | "excluded_protected" | "outside_scope" | "public_address" | "shared_address" | "stale_address" | "no_address" | "unverified_source" | "manual_exclusion";
        };
        /** VmsFindingDetail */
        VmsFindingDetail: {
            /**
             * Cve Intel
             * @default []
             */
            cve_intel: components["schemas"]["FindingCveIntel"][];
            /**
             * Cves Without Intel
             * @default []
             */
            cves_without_intel: string[];
            finding: components["schemas"]["VmsFindingView"];
            /**
             * History
             * @default []
             */
            history: {
                [key: string]: unknown;
            }[];
            /** @default null */
            remediation: components["schemas"]["RemediationTaskView"] | null;
            /**
             * Verifications
             * @default []
             */
            verifications: components["schemas"]["VerificationRequestView"][];
        };
        /** VmsFindingList */
        VmsFindingList: {
            /** Items */
            items: components["schemas"]["VmsFindingView"][];
            /** Total */
            total: number;
        };
        /** VmsFindingView */
        VmsFindingView: {
            /**
             * Also Reported By
             * @description Other sources reporting the same vulnerability on the same asset (counted once)
             */
            also_reported_by?: string[];
            /**
             * Asset Id
             * @description Consolidation: the canonical asset of the host
             * @default null
             */
            asset_id: string | null;
            /**
             * Asset Name
             * @default null
             */
            asset_name: string | null;
            /**
             * Check Id
             * @default null
             */
            check_id: string | null;
            /**
             * Cves
             * @default []
             */
            cves: string[];
            /**
             * Detection State
             * @description What the finding's OWN source reported at its last assessment
             * @default detected
             * @enum {string}
             */
            detection_state: "detected" | "not_detected" | "not_assessed";
            /**
             * First Seen At
             * Format: date-time
             */
            first_seen_at: string;
            /** Host */
            host: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Kev
             * @description Consolidation: a CVE of the finding is in the organization's KEV intelligence
             * @default false
             */
            kev: boolean;
            /**
             * Last Assessed At
             * @default null
             */
            last_assessed_at: string | null;
            /**
             * Last Seen At
             * Format: date-time
             */
            last_seen_at: string;
            /**
             * Not Detected Since
             * @default null
             */
            not_detected_since: string | null;
            /** Occurrences */
            occurrences: number;
            /**
             * Port
             * @default null
             */
            port: number | null;
            /**
             * Priority
             * @enum {string}
             */
            priority: "P1" | "P2" | "P3" | "P4";
            /**
             * Protocol
             * @default null
             */
            protocol: string | null;
            /**
             * Remediation Due At
             * @default null
             */
            remediation_due_at: string | null;
            /**
             * Resolution Basis
             * @default
             * @enum {string}
             */
            resolution_basis: "" | "source_reassessment" | "scan_verification" | "operator" | "risk_accepted" | "false_positive" | "legacy";
            /**
             * Resolved At
             * @default null
             */
            resolved_at: string | null;
            risk: components["schemas"]["RiskScore"];
            severity: components["schemas"]["Severity"];
            /** Source */
            source: string;
            status: components["schemas"]["FindingStatus"];
            /** Title */
            title: string;
        };
        /** VmsOwnershipCreate */
        VmsOwnershipCreate: {
            /**
             * Kind
             * @enum {string}
             */
            kind: "domain" | "ip";
            /**
             * Method
             * @default dns_txt
             * @enum {string}
             */
            method: "dns_txt" | "http_file";
            /** Value */
            value: string;
        };
        /** VmsOwnershipInvalidate */
        VmsOwnershipInvalidate: {
            /** Reason */
            reason: string;
        };
        /** VmsOwnershipList */
        VmsOwnershipList: {
            /** Items */
            items: components["schemas"]["VmsOwnershipView"][];
        };
        /** VmsOwnershipView */
        VmsOwnershipView: {
            /**
             * Active Scopes
             * @default 0
             */
            active_scopes: number;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /** Instructions */
            instructions: string[];
            /**
             * Invalidated At
             * @default null
             */
            invalidated_at: string | null;
            /**
             * Invalidated Reason
             * @default
             */
            invalidated_reason: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "domain" | "ip";
            /**
             * Last Checked At
             * @default null
             */
            last_checked_at: string | null;
            /**
             * Last Failure
             * @default
             */
            last_failure: string;
            /**
             * Method
             * @enum {string}
             */
            method: "dns_txt" | "http_file";
            /**
             * Status
             * @enum {string}
             */
            status: "pending" | "verified" | "failed" | "invalidated";
            /** Token */
            token: string;
            /**
             * Valid Until
             * @default null
             */
            valid_until: string | null;
            /** Value */
            value: string;
            /**
             * Verified At
             * @default null
             */
            verified_at: string | null;
        };
        /** VmsReport */
        VmsReport: {
            /** By Priority */
            by_priority: {
                [key: string]: number;
            };
            /** By Severity */
            by_severity: {
                [key: string]: number;
            };
            /** By Status */
            by_status: {
                [key: string]: number;
            };
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Overdue Remediation */
            overdue_remediation: number;
            /**
             * Scanning
             * @enum {string}
             */
            scanning: "disabled" | "enabled";
            /** Scans Completed 30D */
            scans_completed_30d: number;
            /** Top Findings */
            top_findings: components["schemas"]["VmsFindingView"][];
        };
        /** VmsResultAck */
        VmsResultAck: {
            /** Batch Id */
            batch_id: string;
            /** New Findings */
            new_findings: number;
            /** Observations */
            observations: number;
            /** Refused Out Of Scope */
            refused_out_of_scope: number;
            /**
             * Replayed
             * @default false
             */
            replayed: boolean;
            /** Updated Findings */
            updated_findings: number;
        };
        /** VmsRiskOverview */
        VmsRiskOverview: {
            /** Assets */
            assets: components["schemas"]["RiskAssetRow"][];
            /** By Priority */
            by_priority: {
                [key: string]: number;
            };
            /** By Severity */
            by_severity: {
                [key: string]: number;
            };
            /** Formula */
            formula: string;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /** Internet Facing Findings */
            internet_facing_findings: number;
            /** Kev Findings */
            kev_findings: number;
            /** Overdue */
            overdue: number;
        };
        /** VmsScanCancel */
        VmsScanCancel: {
            /** Reason */
            reason: string;
        };
        /** VmsScanCreate */
        VmsScanCreate: {
            activity: components["schemas"]["ScanActivity"];
            /**
             * Credential Id
             * @description Authenticated (credential-based) vulnerability scan: a vault credential of this organization (vuln_openvas only)
             * @default null
             */
            credential_id: string | null;
            /**
             * Idempotency Key
             * @description Client-chosen key; a repeat with the same key returns the first result
             */
            idempotency_key: string;
            /**
             * Profile
             * @default standard
             * @enum {string}
             */
            profile: "discovery" | "standard" | "full";
            /**
             * Scope Id
             * Format: uuid
             */
            scope_id: string;
            /** Targets */
            targets: string[];
        };
        /** VmsScanList */
        VmsScanList: {
            /** Items */
            items: components["schemas"]["VmsScanView"][];
        };
        /** VmsScanPolicy */
        VmsScanPolicy: {
            /**
             * Address Max Age Hours
             * @default 72
             */
            address_max_age_hours: number;
            /**
             * Authorization Reference
             * @default
             */
            authorization_reference: string;
            /**
             * Auto Enroll
             * @default false
             */
            auto_enroll: boolean;
            /**
             * Configured
             * @description False until the organization saves a policy (the defaults shown are not in force)
             */
            configured: boolean;
            /** Enabled */
            enabled: boolean;
            /** @default vuln_openvas */
            enroll_activity: components["schemas"]["ScanActivity"];
            /** In Window Now */
            in_window_now: boolean;
            /**
             * Installation Mode
             * @enum {string}
             */
            installation_mode: "disabled" | "local_test_targets" | "authorized_scopes";
            /**
             * Max Concurrent Scans
             * @default 1
             */
            max_concurrent_scans: number;
            /**
             * Max Rate Pps
             * @default 100
             */
            max_rate_pps: number;
            /**
             * Max Targets Per Scan
             * @default 32
             */
            max_targets_per_scan: number;
            /**
             * Protected Networks
             * @default []
             */
            protected_networks: string[];
            /**
             * Rescan Interval Days
             * @default 7
             */
            rescan_interval_days: number;
            /**
             * Standing Active
             * @description The organization's single standing scanning authorization is valid now
             * @default false
             */
            standing_active: boolean;
            /**
             * Standing Authorized At
             * @default null
             */
            standing_authorized_at: string | null;
            /**
             * Standing Authorized By Label
             * @default null
             */
            standing_authorized_by_label: string | null;
            /**
             * Standing Valid Until
             * @default null
             */
            standing_valid_until: string | null;
            /**
             * Timezone
             * @default UTC
             */
            timezone: string;
            /**
             * Updated At
             * @default null
             */
            updated_at: string | null;
            /**
             * Updated By Label
             * @default null
             */
            updated_by_label: string | null;
            /**
             * Windows
             * @default []
             */
            windows: components["schemas"]["PolicyWindow"][];
        };
        /**
         * VmsScanPolicyUpdate
         * @description The organization's standing scan authorization (vms:scope). Enabling requires an authorization reference and at
         *     least one window. auto_enroll enrolls imported assets that fall inside an approved scope; it never widens a scope.
         */
        VmsScanPolicyUpdate: {
            /**
             * Address Max Age Hours
             * @default 72
             */
            address_max_age_hours: number;
            /**
             * Authorization Reference
             * @default
             */
            authorization_reference: string;
            /**
             * Auto Enroll
             * @default false
             */
            auto_enroll: boolean;
            /** Enabled */
            enabled: boolean;
            /** @default vuln_openvas */
            enroll_activity: components["schemas"]["ScanActivity"];
            /**
             * Max Concurrent Scans
             * @default 1
             */
            max_concurrent_scans: number;
            /**
             * Max Rate Pps
             * @default 100
             */
            max_rate_pps: number;
            /**
             * Max Targets Per Scan
             * @default 32
             */
            max_targets_per_scan: number;
            /**
             * Protected Networks
             * @default []
             */
            protected_networks: string[];
            /**
             * Rescan Interval Days
             * @default 7
             */
            rescan_interval_days: number;
            /**
             * Timezone
             * @default UTC
             */
            timezone: string;
            /**
             * Windows
             * @default []
             */
            windows: components["schemas"]["PolicyWindow"][];
        };
        /** VmsScanView */
        VmsScanView: {
            activity: components["schemas"]["ScanActivity"];
            /**
             * Asset Ids
             * @default []
             */
            asset_ids: string[];
            /**
             * Cancel Requested At
             * @default null
             */
            cancel_requested_at: string | null;
            /**
             * Cancel Requested By
             * @default null
             */
            cancel_requested_by: string | null;
            /**
             * Claimed At
             * @default null
             */
            claimed_at: string | null;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Engine Status
             * @default null
             */
            engine_status: string | null;
            /**
             * Error
             * @default null
             */
            error: string | null;
            /**
             * Eta Seconds
             * @description Only from the scanner's progress; null = unavailable
             * @default null
             */
            eta_seconds: number | null;
            /**
             * Finished At
             * @default null
             */
            finished_at: string | null;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Origin
             * @default manual
             * @enum {string}
             */
            origin: "manual" | "schedule" | "rescan" | "enrollment";
            /**
             * Outcome
             * @default {}
             */
            outcome: {
                [key: string]: unknown;
            };
            /**
             * Percent
             * @description The scanner's own progress, when it reports one
             * @default null
             */
            percent: number | null;
            /**
             * Progress
             * @description targets_total, targets_reported, per-target outcomes, observations
             * @default {}
             */
            progress: {
                [key: string]: unknown;
            };
            /**
             * Scope Id
             * Format: uuid
             */
            scope_id: string;
            /**
             * Stages
             * @description Stages backed by real evidence only (timestamps, worker or scanner reports)
             * @default []
             */
            stages: components["schemas"]["ScanStage"][];
            /**
             * State
             * @enum {string}
             */
            state: "queued" | "running" | "completed" | "failed" | "cancelled";
            /** Targets */
            targets: string[];
        };
        /** VmsScheduleCreate */
        VmsScheduleCreate: {
            activity: components["schemas"]["ScanActivity"];
            /**
             * Cadence
             * @enum {string}
             */
            cadence: "daily" | "weekly" | "monthly";
            /**
             * Enabled
             * @default false
             */
            enabled: boolean;
            /** Name */
            name: string;
            /**
             * Scope Id
             * Format: uuid
             */
            scope_id: string;
            /** Targets */
            targets: string[];
        };
        /** VmsScheduleList */
        VmsScheduleList: {
            /** Items */
            items: components["schemas"]["VmsScheduleView"][];
        };
        /** VmsScheduleUpdate */
        VmsScheduleUpdate: {
            /** Enabled */
            enabled: boolean;
        };
        /** VmsScheduleView */
        VmsScheduleView: {
            /** Activity */
            activity: string;
            /** Cadence */
            cadence: string;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /** Enabled */
            enabled: boolean;
            /** Execution */
            execution: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Last Job Id
             * @default null
             */
            last_job_id: string | null;
            /** Name */
            name: string;
            /**
             * Next Run At
             * Format: date-time
             */
            next_run_at: string;
            /**
             * Scope Id
             * Format: uuid
             */
            scope_id: string;
            /** Targets */
            targets: string[];
        };
        /**
         * VmsScopeCreate
         * @description Human API (vms:scope). An approved scope is the only thing a scan may touch.
         */
        VmsScopeCreate: {
            /** Allowed Activities */
            allowed_activities: components["schemas"]["ScanActivity"][];
            /**
             * Authorization Reference
             * @description Explicit authorization for a third-party or unverified public target. Not needed when `ownership_id` is given
             * @default
             */
            authorization_reference: string;
            entry: components["schemas"]["ScopeEntry"];
            /**
             * Ownership Id
             * @description A verified ownership claim that covers this target (replaces the manual approval for targets the organization owns)
             * @default null
             */
            ownership_id: string | null;
            /**
             * Valid Days
             * @default 30
             */
            valid_days: number;
        };
        /** VmsScopeList */
        VmsScopeList: {
            /** Items */
            items: components["schemas"]["VmsScopeView"][];
        };
        /** VmsScopeView */
        VmsScopeView: {
            /** Allowed Activities */
            allowed_activities: components["schemas"]["ScanActivity"][];
            /** Authorization Reference */
            authorization_reference: string;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            entry: components["schemas"]["ScopeEntry"];
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Valid Until
             * Format: date-time
             */
            valid_until: string;
        };
        /**
         * VmsStatus
         * @description VMS readiness for the active organization: whether scanning may run and which V2 workers have reported.
         */
        VmsStatus: {
            /** Reason */
            reason: string;
            /**
             * Scanning
             * @enum {string}
             */
            scanning: "disabled" | "enabled";
            /**
             * Workers
             * @default []
             */
            workers: components["schemas"]["VmsWorkerStatus"][];
        };
        /** VmsWorkerStatus */
        VmsWorkerStatus: {
            /** Component Version */
            component_version: string;
            /**
             * Engine
             * @description The engine the worker runs (from its heartbeat), e.g. engine.greenbone_gmp
             * @default null
             */
            engine: string | null;
            /**
             * Engine Detail
             * @description What the worker declares: networks it can reach, limits, or why it is disabled
             * @default null
             */
            engine_detail: string | null;
            /** Identity Name */
            identity_name: string;
            /**
             * Last Heartbeat At
             * Format: date-time
             */
            last_heartbeat_at: string;
            /** Stale */
            stale: boolean;
            /**
             * State
             * @enum {string}
             */
            state: "ok" | "degraded" | "failing" | "unconfigured";
        };
        /** VulnerabilityAnalytics */
        VulnerabilityAnalytics: {
            /** Age Buckets */
            age_buckets: {
                [key: string]: number;
            };
            /**
             * Bucket
             * @enum {string}
             */
            bucket: "day" | "week";
            /** By Status */
            by_status: {
                [key: string]: number;
            };
            /** Days */
            days: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /**
             * Median Days To Fix
             * @default null
             */
            median_days_to_fix: number | null;
            /**
             * Notes
             * @default []
             */
            notes: string[];
            /** Open Total */
            open_total: number;
            /** Overdue Remediation */
            overdue_remediation: number;
            /** Severity By Priority */
            severity_by_priority: {
                [key: string]: {
                    [key: string]: number;
                };
            };
            /** Trend */
            trend: components["schemas"]["TrendBucket"][];
        };
        /** VulnerabilitySummary */
        VulnerabilitySummary: {
            /**
             * Critical
             * @default null
             */
            critical: number | null;
            /**
             * High
             * @default null
             */
            high: number | null;
            /**
             * Low
             * @default null
             */
            low: number | null;
            /**
             * Medium
             * @default null
             */
            medium: number | null;
            source: components["schemas"]["ConnectorState"];
            /**
             * Total
             * @description null when the source is unavailable; never a guessed 0
             * @default null
             */
            total: number | null;
        };
        /** WatchCreate */
        WatchCreate: {
            /** Entity Id */
            entity_id: string;
            /**
             * Entity Type
             * @enum {string}
             */
            entity_type: "cve" | "vendor" | "product";
            /** Events */
            events?: ("new" | "kev_added" | "modified" | "rejected")[];
            /**
             * Frequency
             * @default instant
             * @enum {string}
             */
            frequency: "instant" | "daily";
            /**
             * Min Priority
             * @default any
             * @enum {string}
             */
            min_priority: "any" | "medium" | "high" | "critical";
        };
        /** WatchList */
        WatchList: {
            /**
             * As Of
             * Format: date-time
             */
            as_of: string;
            /** Items */
            items: components["schemas"]["WatchView"][];
            /**
             * Next Cursor
             * @default null
             */
            next_cursor: string | null;
            /**
             * Notices
             * @description Attribution text the page must show (for example the NVD notice)
             */
            notices?: string[];
            /** Source Health */
            source_health: components["schemas"]["SourceHealthBrief"][];
            /** Total */
            total: number;
        };
        /** WatchSubject */
        WatchSubject: {
            /**
             * Active
             * @default true
             */
            active: boolean;
            /**
             * Created At
             * Format: date-time
             */
            created_at: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Notes
             * @default
             */
            notes: string;
            /**
             * Owner Label
             * @default
             */
            owner_label: string;
            /**
             * Platform
             * @default
             */
            platform: string;
            /**
             * Status
             * @default active
             * @enum {string}
             */
            status: "active" | "paused" | "retired";
            type: components["schemas"]["WatchSubjectType"];
            /** Value */
            value: string;
            /**
             * Watchlist
             * @default
             */
            watchlist: string;
        };
        /** WatchSubjectCreate */
        WatchSubjectCreate: {
            /**
             * Consent Reference
             * @description Required for EXECUTIVE subjects (personal data, NDPA)
             * @default null
             */
            consent_reference: string | null;
            /**
             * Notes
             * @default
             */
            notes: string;
            /**
             * Platform
             * @default
             */
            platform: string;
            type: components["schemas"]["WatchSubjectType"];
            /** Value */
            value: string;
            /**
             * Watchlist
             * @default
             */
            watchlist: string;
        };
        /** WatchSubjectList */
        WatchSubjectList: {
            /** Items */
            items: components["schemas"]["WatchSubject"][];
        };
        /**
         * WatchSubjectType
         * @enum {string}
         */
        WatchSubjectType: "brand_name" | "domain" | "executive" | "social_account" | "mobile_app" | "code_repository_term";
        /**
         * WatchSubjectUpdate
         * @description Lifecycle and ownership of a subject. `take_ownership` makes the caller the owner.
         */
        WatchSubjectUpdate: {
            /**
             * Notes
             * @default null
             */
            notes: string | null;
            /**
             * Status
             * @default null
             */
            status: ("active" | "paused" | "retired") | null;
            /**
             * Take Ownership
             * @default false
             */
            take_ownership: boolean;
            /**
             * Watchlist
             * @default null
             */
            watchlist: string | null;
        };
        /** WatchUpdate */
        WatchUpdate: {
            /**
             * Events
             * @default null
             */
            events: ("new" | "kev_added" | "modified" | "rejected")[] | null;
            /**
             * Frequency
             * @default null
             */
            frequency: ("instant" | "daily") | null;
            /**
             * Min Priority
             * @default null
             */
            min_priority: ("any" | "medium" | "high" | "critical") | null;
            /**
             * Paused
             * @default null
             */
            paused: boolean | null;
        };
        /** WatchView */
        WatchView: {
            /** Entity Id */
            entity_id: string;
            /**
             * Entity Type
             * @enum {string}
             */
            entity_type: "cve" | "vendor" | "product" | "actor" | "campaign" | "malware" | "technique" | "indicator";
            /** Events */
            events: string[];
            /**
             * Frequency
             * @enum {string}
             */
            frequency: "instant" | "daily";
            /** Id */
            id: string;
            /**
             * Min Priority
             * @enum {string}
             */
            min_priority: "any" | "medium" | "high" | "critical";
            /** Paused */
            paused: boolean;
        };
        /**
         * WazuhAgentContext
         * @description What the Wazuh connector reports for the asset's agent. `source` says where it came from (local fixture, live,
         *     unconfigured or unavailable). Wazuh vulnerability detection is a separate method from VMS scanning.
         */
        WazuhAgentContext: {
            /** Agent Id */
            agent_id: string;
            /**
             * Agent Version
             * @default null
             */
            agent_version: string | null;
            /**
             * Groups
             * @default []
             */
            groups: string[];
            /**
             * Last Keepalive At
             * @default null
             */
            last_keepalive_at: string | null;
            /**
             * Name
             * @default null
             */
            name: string | null;
            /** @default null */
            sca: components["schemas"]["ScaSummary"] | null;
            source: components["schemas"]["ConnectorState"];
            /**
             * Status
             * @default null
             */
            status: string | null;
            /**
             * Status Facts
             * @default []
             */
            status_facts: components["schemas"]["StatusFact"][];
            /** @default null */
            vulnerabilities: components["schemas"]["VulnerabilitySummary"] | null;
        };
        /** WazuhAgentRef */
        WazuhAgentRef: {
            /**
             * Groups
             * @default []
             */
            groups: string[];
            /** Id */
            id: string;
            /**
             * Name
             * @default
             */
            name: string;
        };
        /** WazuhAlertIn */
        WazuhAlertIn: {
            agent: components["schemas"]["WazuhAgentRef"];
            /**
             * Id
             * @description Wazuh alert id; dedupe key per organization
             */
            id: string;
            /**
             * Raw
             * @description Original alert; stored capped at 32 KB
             * @default {}
             */
            raw: {
                [key: string]: unknown;
            };
            rule: components["schemas"]["WazuhRule"];
            /**
             * Src Ip
             * @default null
             */
            src_ip: string | null;
            /**
             * Timestamp
             * Format: date-time
             */
            timestamp: string;
        };
        /**
         * WazuhEndpoint
         * @description Read model of a Wazuh agent mapped to an asset. Ownership comes from the group/source map, never the agent.
         */
        WazuhEndpoint: {
            /** Agent Id */
            agent_id: string;
            /**
             * Agent Version
             * @default null
             */
            agent_version: string | null;
            /**
             * Asset Id
             * Format: uuid
             */
            asset_id: string;
            /**
             * Groups
             * @default []
             */
            groups: string[];
            /**
             * Last Keepalive At
             * @default null
             */
            last_keepalive_at: string | null;
            /**
             * Manager Id
             * Format: uuid
             */
            manager_id: string;
            /** Name */
            name: string;
            /**
             * Os Platform
             * @default null
             */
            os_platform: string | null;
            /**
             * Os Version
             * @default null
             */
            os_version: string | null;
            /**
             * Status
             * @enum {string}
             */
            status: "active" | "disconnected" | "never_connected" | "pending";
        };
        /** WazuhRule */
        WazuhRule: {
            /**
             * Description
             * @default
             */
            description: string;
            /** Id */
            id: string;
            /** Level */
            level: number;
            /**
             * Mitre Ids
             * @default []
             */
            mitre_ids: string[];
        };
        /** Window */
        Window: {
            /**
             * Bucket
             * @enum {string}
             */
            bucket: "day" | "week";
            /** Days */
            days: number;
            /**
             * Generated At
             * Format: date-time
             */
            generated_at: string;
            /**
             * Notes
             * @default []
             */
            notes: string[];
        };
        /**
         * WorkerCredential
         * @description Sent only to the VMS worker that holds the claimed job referencing this credential (same organization).
         */
        WorkerCredential: {
            /**
             * Credential Id
             * Format: uuid
             */
            credential_id: string;
            /**
             * Kind
             * @enum {string}
             */
            kind: "ssh_password" | "ssh_key" | "smb" | "esxi" | "snmp" | "snmp_v3" | "api_key" | "oauth_client";
            /** Secret */
            secret: string;
            /** Username */
            username: string;
        };
        /** WorkerFinish */
        WorkerFinish: {
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * Outcome
             * @enum {string}
             */
            outcome: "completed" | "failed" | "cancelled";
        };
        /**
         * WorkerProgress
         * @description A worker's report on a running job: its stage and the scanner's own progress. The answer says whether the job
         *     must be cancelled; the worker then stops the real scan (for Greenbone: stops and deletes the task).
         */
        WorkerProgress: {
            /**
             * Detail
             * @default
             */
            detail: string;
            /**
             * Percent
             * @default null
             */
            percent: number | null;
            /**
             * Stage
             * @enum {string}
             */
            stage: "starting" | "submitted" | "scanning" | "report_retrieved";
        };
        /** WorkerProgressAck */
        WorkerProgressAck: {
            /** Cancel */
            cancel: boolean;
        };
        /** EvidenceView */
        novrsoc_contracts__v1__cti__EvidenceView: {
            /**
             * Observed At
             * @default null
             */
            observed_at: string | null;
            /** Original Url */
            original_url: string;
            /** Publisher */
            publisher: string;
            /**
             * Revision
             * @default null
             */
            revision: string | null;
        };
        /** EvidenceView */
        novrsoc_contracts__v1__vlm__EvidenceView: {
            /** Authenticated */
            authenticated: boolean;
            /** Detail */
            detail: string;
            /** Engine */
            engine: string;
            /**
             * Id
             * Format: uuid
             */
            id: string;
            /**
             * Observed At
             * Format: date-time
             */
            observed_at: string;
            /**
             * Qod
             * @default null
             */
            qod: number | null;
            /**
             * Solution
             * @default
             */
            solution: string;
            /** Source */
            source: string;
            /** Summary */
            summary: string;
        };
    };
    responses: never;
    parameters: never;
    requestBodies: never;
    headers: never;
    pathItems: never;
}
export type $defs = Record<string, never>;
export type operations = Record<string, never>;
