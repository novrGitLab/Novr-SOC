// NHAAI presentation: analyst-facing screens show NovrSOC's NHAAI branding and plain-language outcomes. The underlying
// model and runtime identifiers are technical diagnostics, shown only to platform staff (platform:monitor) and kept in
// the worker's technical logs. Limitations are never hidden: the limited-pilot status and every failure stay visible.

export const NHAI_PRODUCT = 'NHAAI Local Intelligence';

export const NHAI_PILOT_NOTE = 'Limited pilot: NHAAI runs on a small local model, so drafts are less reliable. Every statement must cite '
    + 'the evidence, deterministic checks still apply, and an analyst reviews each draft before it is used.';

/** What each job failure code means for an analyst (raw codes stay in the audit trail and admin diagnostics). */
export const NHAI_FAILURE: Record<string, string> = {
    invalid_model_output: 'NHAAI could not produce a well-formed, evidence-cited draft. Nothing was stored; retry, or investigate manually.',
    output_invalid: 'NHAAI could not produce a well-formed, evidence-cited draft. Nothing was stored; retry, or investigate manually.',
    ungrounded_ioc: 'The draft named an indicator that is not in the evidence, so it was rejected. Nothing was stored.',
    backend_unavailable: 'The NVIDIA AI service is unavailable, so the analysis could not run. The job is retried automatically while attempts remain.',
    timeout: 'Investigation processing did not finish in time. Retry, or investigate manually.',
    concurrency_limit: 'Investigation processing is busy. The job is retried automatically.',
    subject_missing: 'The record no longer exists.',
    invalid_bundle: 'The stored evidence was invalid; start a new investigation.',
    scope_violation: 'Evidence from another organization was refused.',
    expired: 'The job waited too long and expired. Start a new investigation.',
};

export const nhaiFailure = (code: string | null | undefined): string =>
    (code && NHAI_FAILURE[code]) || 'Investigation processing failed. Retry, or investigate manually.';

/** A readiness reason without runtime identifiers (the heartbeat detail carries model and runtime names). */
export function nhaiReason(reason: string, admin: boolean): string {
    if (admin) return reason;
    if (/^The NHAAI worker reports /.test(reason)) return 'Investigation processing reports a problem; platform staff can see the technical detail.';
    return reason.replace(/\b(model=)?[a-z0-9.-]*(qwen|llama|mistral|phi|gemma|nemotron)[a-z0-9.:_/-]*/gi, 'the AI model');
}
