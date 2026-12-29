"""The organization scanning agreement: its versioned text and the helpers that record and read an acceptance.

It is an agreement record, not an access policy: accepting it creates no route, grants no network reachability and does not widen the
technical safeguards (protected networks, rate and target limits, scan windows, tenant isolation, audit). Scanning starts only for an
organization with an accepted, unwithdrawn agreement."""
from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Connection

VERSION = "2026-12-29"
TITLE = "Organization vulnerability scanning agreement"
TEXT = """\
1. Authority. The person accepting confirms that they are authorized to bind the organization, and that the organization owns, or is
   legally entitled to assess, every network it registers in NovrSOC.
2. What NovrSOC will do. For networks the organization registers, NovrSOC may discover hosts and services (host detection, TCP service
   identification, banners) and run non-destructive vulnerability assessments of the discovered assets, automatically and repeatedly.
   It does not run exploits, denial-of-service tests or password guessing.
3. Network registration. Accepting this agreement does not connect any network. Reachability needs a connector and a verified route;
   the organization remains responsible for the networks it registers and for third-party devices on them.
4. Safeguards that stay in force. Assessments honour the organization's protected networks, scan windows, rate and concurrency limits;
   only private addresses of registered networks are assessed; every action is audited.
5. Impact. Scanning can, rarely, disturb fragile devices. The organization accepts this risk and will exclude such devices as
   protected networks.
6. Withdrawal. An administrator can withdraw this agreement at any time. Scanning stops: queued work is not started and no new
   assessment is queued.
"""


def active(conn: Connection):
    """The organization's accepted agreement (current org), or None."""
    return conn.execute(text("""SELECT id, version, full_name, email, accepted_at, accepted_by FROM novrsoc.scan_agreements
                                WHERE status = 'accepted' AND org_id = novrsoc.app_org() LIMIT 1""")).mappings().first()


def history(conn: Connection) -> list:
    return list(conn.execute(text("""SELECT id, version, full_name, email, accepted_at, status, withdrawn_at FROM novrsoc.scan_agreements WHERE org_id = novrsoc.app_org()
                                     ORDER BY accepted_at DESC LIMIT 50""")).mappings())
