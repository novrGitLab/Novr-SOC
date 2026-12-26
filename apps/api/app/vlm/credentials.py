"""Credential bindings and what scans prove about a credential. No secret is read, returned or logged here.

A credential must be bound to a scope before a scan may use it, so a credential created for one client network cannot be pointed
at another by a typo. There is no safe way to "test" a login outside a scan (Greenbone offers none, and a probe from the API would
be an unscoped login attempt), so the test result is what the last scan that used the credential proved:
  succeeded  the scan completed and at least one finding came from a credentialed (on-host) check
  failed     the scan completed but no credentialed check reported, or the scan failed: the login may have been refused, the account
             may lack rights, or the host may have no local checks. The detail says which of these the evidence supports.
"""
from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Connection


def record_outcome(conn: Connection, job, outcome: str) -> None:
    """Called when a Greenbone job that carried a credential finished."""
    if job.credential_id is None or job.activity != "vuln_openvas":
        return
    if outcome == "completed":
        n = conn.execute(text("SELECT count(*) FROM novrsoc.vlm_finding_evidence WHERE job_id = :j AND authenticated"), {"j": job.id}).scalar() or 0
        state = "succeeded" if n else "failed"
        detail = (f"{n} finding(s) came from credentialed checks" if n else
                  "The scan completed but no credentialed check reported: the login may have been refused or the host has no local checks")
    elif outcome == "cancelled":
        return
    else:
        state, detail = "failed", "The scan failed before it produced credentialed evidence"
    conn.execute(text("""UPDATE novrsoc.vlm_credential_bindings SET last_test_state = :s, last_test_detail = :d, last_tested_at = now()
                         WHERE credential_id = :c AND scope_id = :sc"""), {"s": state, "d": detail[:300], "c": job.credential_id, "sc": job.scope_id})
