# MFA recovery procedure

Status: written for the source in this repository. It has **not** been exercised against a deployed system. Rehearse it
on a non-production copy before relying on it (see "Rehearsal"). Enforcement of MFA for any role stays **off**
(`NOVRSOC_MFA_REQUIRED_ROLES` empty) until management approves the policy (DEC-7) and this procedure has been rehearsed.

There is no unaudited bypass and no "skip MFA" switch. Recovery always removes the factor, forces a new password, revokes
every session and makes the owner enrol again.

## Who may do what

| Situation | Who acts | How |
|---|---|---|
| User still signed in, wants to turn MFA off or re-enrol | The user | `POST /api/v1/auth/mfa/disable` (password + current code). All sessions are revoked; sign in again. |
| User lost the authenticator but has recovery codes | The user | Sign in with a recovery code, then disable and re-enrol. Each code works once. |
| User lost the authenticator **and** the recovery codes | Operator + approver | `python -m app.cli mfa-reset` (below). |
| The only platform administrator is locked out | Two operators with database-owner access | Same command. Escalate under "Emergency". |

Operators are named Cybernovr staff who hold the schema-owner credential (`NOVRSOC_MIGRATION_DATABASE_URL`). The
approver must be a different person from the operator. The command refuses if the two names match. It cannot
authenticate people itself, so dual control is a procedural requirement that the audit event records.

## Steps

1. **Receive the request** through a channel already tied to the account owner (a ticket opened from the organisation's
   registered administrator contact, or a call-back to a number on file). A request that arrives only by email from the
   locked-out address is not sufficient.
2. **Verify identity.** Confirm at least two independent facts: the registered contact confirms the request, and a
   second authorised person in the same organisation (an organisation administrator) vouches for it. For a platform
   administrator, the second voucher is another platform administrator or the Cybernovr owner. Record the evidence in
   the ticket. Never record secrets, codes or passwords in the ticket.
3. **Approve.** The approver reads the ticket and replies with a written approval naming the account and the ticket
   reference.
4. **Dry run.** The operator runs, on Server 2 in the API container:

   ```
   python -m app.cli mfa-reset --email <address> --operator <name> --approver <name> --ticket <ref>
   ```

   It changes nothing and prints how many live sessions would be revoked.
5. **Execute.** Add `--execute`. The command, in one database transaction:
   - clears the secret, recovery codes, replay counter and any open sign-in challenge;
   - revokes every session of the account;
   - forces a password change at the next sign-in;
   - writes the audit event `MFA_RESET_BY_OPERATOR` (operator, approver, ticket, sessions revoked).
6. **Hand over safely.** Tell the owner, over a channel already tied to them, to sign in with their existing password,
   set a new password when prompted, then enrol an authenticator and store the new recovery codes. If the password may
   also be compromised, issue a temporary password first through the existing administrator reset (it is shown once,
   and its sessions are revoked).
7. **Review.** The approver confirms the audit event exists and closes the ticket. Review `MFA_RESET_BY_OPERATOR` events
   monthly; any event without a matching ticket is an incident.

## Special cases

- **Lost authenticator, recovery codes still held:** no operator is needed. Sign in with a recovery code.
- **Recovery codes exposed:** the user regenerates them (`POST /api/v1/auth/mfa/recovery-codes`, needs a current code).
  If they also lost the authenticator, treat as a full reset above.
- **Vault key lost or changed (`mfa_unavailable` for everyone):** this is not an account problem. Restore the vault key
  file (see NOVR_INTELLIGENCE.md, vault section). Resetting accounts one by one is a last resort and needs the same
  approvals for each. Until the vault key backup is defined (DEC-14), do not enforce MFA for administrators.
- **Suspected compromise of an account with MFA:** disable the account (administrator status change, which revokes
  sessions), investigate, then run the steps above before re-enabling.

## Emergency (no administrator can sign in)

1. Two Cybernovr operators, one acting as operator and one as approver, run the command for the locked-out platform
   administrator, with a ticket noting the emergency and why the normal verification could not be done in full.
2. The Cybernovr owner reviews the audit event and ticket within one business day.
3. If the owner is unreachable and the platform is down for operators, escalate through the organisation's incident
   process. Do not edit the `users` table by hand: use the command so the change is audited.

## Rehearsal (before enforcement)

On a restored copy: enrol a test administrator, lose the factor, run the dry run and the reset, confirm that old
sessions are rejected, that sign-in requires a new password, that re-enrolment works, and that the audit event is
present. Record the date and who ran it. Then, and only then, ask management to approve enforcement.

## Limits

- The command needs the schema-owner database credential. Treat that credential as the crown jewel; it is not a
  routine tool.
- Recovery depends on migration `0027_ai_usage_mfa`, which is **not yet applied anywhere**.
- Names passed to `--operator` and `--approver` are typed, not authenticated. The control is the people and the ticket.
