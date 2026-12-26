"""Email Security cross-message investigations (migration 0039). Synthetic metadata only; no provider call.

Proves: related messages join ONE investigation while each recipient keeps their own evidence; replaying a correlation
or a delivery creates nothing twice; one message to one recipient on shared infrastructure opens nothing; the lookup
outcome (confirmed / no_result) is recorded; a case opened twice (manual + automatic path) is one case; another
organization never sees or joins the investigation."""
import json
import uuid

import pytest
from sqlalchemy import text

from app import devseed

from app.protection import email_investigations as inv


class _W:
    def __init__(self, alpha, beta):
        self.alpha, self.beta = alpha, beta


@pytest.fixture()
def world(owner):
    """Two FRESH organizations per test, so earlier tests' messages never leak into a count."""
    tag = uuid.uuid4().hex[:6]
    with owner.begin() as c:
        return _W(devseed.create_org(c, f"ei-a-{tag}", f"Email inv A {tag}"), devseed.create_org(c, f"ei-b-{tag}", f"Email inv B {tag}"))


def _event(owner, org, *, recipient, sender_domain="evil-lookalike.example", urls=None, ip="203.0.113.9"):
    with owner.begin() as c:
        return c.execute(text("""INSERT INTO novrsoc.email_events (org_id, provider, provider_event_id, sender, sender_domain, recipient, subject,
                                   received_at, source_ip, urls, categories, action, risk)
                                 VALUES (:o, 'microsoft_graph', :pid, :s, :sd, :r, 'Invoice', now(), CAST(:ip AS inet), CAST(:u AS jsonb),
                                         ARRAY['phishing'], 'allow', 'high') RETURNING id"""),
                         {"o": org, "pid": uuid.uuid4().hex, "s": f"a@{sender_domain}", "sd": sender_domain, "r": recipient, "ip": ip,
                          "u": json.dumps(urls or [])}).scalar()


def _track_lookalike(owner, org, domain):
    with owner.begin() as c:
        sid = c.execute(text("""INSERT INTO novrsoc.brand_watch_subjects (org_id, type, value) VALUES (:o, 'domain', 'alpha.example')
                                ON CONFLICT (org_id, type, value) DO UPDATE SET active = true RETURNING id"""), {"o": org}).scalar()
        c.execute(text("""INSERT INTO novrsoc.brand_findings (org_id, subject_id, source, value, summary, severity)
                          VALUES (:o, :s, 'rdap', :d, 'registered lookalike', 'high') ON CONFLICT DO NOTHING"""), {"o": org, "s": sid, "d": domain})


def _run(app_engine, org):
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(org)})
        return inv.correlate(c, org)


def _count(owner, sql, **p):
    with owner.connect() as c:
        return c.execute(text(sql), p).scalar()


def test_related_messages_join_one_investigation_and_keep_each_recipient(owner, app_engine, world):
    _track_lookalike(owner, world.alpha, "evil-lookalike.example")
    a = _event(owner, world.alpha, recipient="one@alpha.example")
    b = _event(owner, world.alpha, recipient="two@alpha.example")
    assert _run(app_engine, world.alpha)["joined"] == 2
    ids = {_count(owner, "SELECT investigation_id FROM novrsoc.email_events WHERE id = :i", i=i) for i in (a, b)}
    assert len(ids) == 1 and None not in ids
    assert _count(owner, "SELECT count(*) FROM novrsoc.email_investigations WHERE org_id = :o", o=world.alpha) == 1
    assert _count(owner, "SELECT count(DISTINCT recipient) FROM novrsoc.email_events WHERE investigation_id = :i", i=ids.pop()) == 2


def test_replay_creates_nothing_twice(owner, app_engine, world):
    _track_lookalike(owner, world.alpha, "evil-lookalike.example")
    _event(owner, world.alpha, recipient="one@alpha.example")
    _run(app_engine, world.alpha)
    assert _run(app_engine, world.alpha) == {"correlated": 0, "joined": 0, "failed": 0}      # already correlated
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.email_events SET correlated_at = NULL WHERE org_id = :o"), {"o": world.alpha})
    _run(app_engine, world.alpha)                                                           # forced replay
    assert _count(owner, "SELECT count(*) FROM novrsoc.email_investigations WHERE org_id = :o", o=world.alpha) == 1
    assert _count(owner, "SELECT count(*) FROM novrsoc.email_investigation_timeline WHERE org_id = :o AND kind = 'message_added'", o=world.alpha) == 1


def test_untracked_domain_and_shared_infrastructure_open_nothing(owner, app_engine, world):
    _event(owner, world.alpha, recipient="one@alpha.example", sender_domain="unknown-sender.example", ip="198.51.100.4")
    _event(owner, world.alpha, recipient="two@alpha.example", sender_domain="sendgrid.net",
           urls=[{"domain": "docs.google.com", "url": "https://docs.google.com/x"}], ip="198.51.100.5")
    assert _run(app_engine, world.alpha)["joined"] == 0
    assert _count(owner, "SELECT count(*) FROM novrsoc.email_investigations WHERE org_id = :o", o=world.alpha) == 0
    assert _count(owner, "SELECT count(*) FROM novrsoc.email_lookups WHERE org_id = :o AND outcome = 'no_result'", o=world.alpha) >= 1


def test_same_link_to_two_recipients_correlates_but_one_does_not(owner, app_engine, world):
    link = [{"domain": "payroll-update.example", "url": "https://payroll-update.example/x"}]
    _event(owner, world.alpha, recipient="one@alpha.example", sender_domain="s1.example", urls=link, ip="198.51.100.6")
    assert _run(app_engine, world.alpha)["joined"] == 0
    _event(owner, world.alpha, recipient="two@alpha.example", sender_domain="s2.example", urls=link, ip="198.51.100.7")
    assert _run(app_engine, world.alpha)["joined"] == 1
    assert _count(owner, "SELECT count(*) FROM novrsoc.email_events WHERE org_id = :o AND investigation_id IS NOT NULL", o=world.alpha) == 2


def test_other_organizations_never_join(owner, app_engine, world):
    _track_lookalike(owner, world.alpha, "evil-lookalike.example")
    _event(owner, world.alpha, recipient="one@alpha.example")
    other = _event(owner, world.beta, recipient="x@beta.example")
    _run(app_engine, world.alpha)
    _run(app_engine, world.beta)
    assert _count(owner, "SELECT investigation_id FROM novrsoc.email_events WHERE id = :i", i=other) is None
    assert _count(owner, "SELECT count(*) FROM novrsoc.email_investigations WHERE org_id = :o", o=world.beta) == 0


def test_one_case_per_investigation_however_often_it_is_opened(owner, app_engine, world):
    _track_lookalike(owner, world.alpha, "evil-lookalike.example")
    _event(owner, world.alpha, recipient="one@alpha.example")
    _event(owner, world.alpha, recipient="two@alpha.example")
    _run(app_engine, world.alpha)
    iid = _count(owner, "SELECT id FROM novrsoc.email_investigations WHERE org_id = :o", o=world.alpha)

    def creator(c, title, severity, source_id, summary):
        r = c.execute(text("""INSERT INTO novrsoc.cases (org_id, title, severity, source, source_id) VALUES (:o, :t, :s, 'email_investigation', :x)
                              ON CONFLICT (org_id, source, source_id) DO UPDATE SET title = novrsoc.cases.title RETURNING id, (xmax = 0) AS ins"""),
                      {"o": world.alpha, "t": title, "s": severity, "x": source_id}).one()
        return r.id, r.ins
    out = []
    for _ in range(2):
        with app_engine.begin() as c:
            c.execute(text("SELECT set_config('app.org_id', :v, true)"), {"v": str(world.alpha)})
            out.append(inv.case_for_investigation(c, world.alpha, iid, creator=creator, actor_label="t"))
    assert out[0][0] == out[1][0] and out[0][1] is True and out[1][1] is False
    assert _count(owner, "SELECT count(DISTINCT case_id) FROM novrsoc.email_events WHERE investigation_id = :i", i=iid) == 1
