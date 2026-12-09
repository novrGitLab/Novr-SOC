"""TOTP second factor: enrolment, challenge sign-in, replay protection, recovery codes, session revocation, fail-closed.

Time is controlled (the TOTP counter is patched), so no test depends on the wall clock. Every test creates its own
users, so the shared world users never acquire a second factor. Rate limits are off here (they are exercised in
test_mfa_rate_limit at the end, with their own app)."""
import base64
import json
import os
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app import devseed
from app.core import totp
from app.main import create_app
from tests.conftest import PASSWORD, audit_actions

C0 = 1_000_000  # the controlled TOTP time step


@pytest.fixture()
def clock(monkeypatch):
    state = {"c": C0}
    monkeypatch.setattr(totp, "current_counter", lambda now=None: state["c"])
    return state


@pytest.fixture(scope="module")
def vault_file(tmp_path_factory):
    key = tmp_path_factory.mktemp("mfa-vault") / "vault.key"
    key.write_text(base64.b64encode(os.urandom(32)).decode())
    return str(key)


@pytest.fixture(scope="module")
def mfa_app(settings, vault_file):
    return create_app(settings.model_copy(update={"vault_key_file": vault_file, "rate_limits_enabled": False}))


@pytest.fixture(scope="module")
def required_app(settings, vault_file):
    return create_app(settings.model_copy(update={"vault_key_file": vault_file, "rate_limits_enabled": False,
                                                  "mfa_required_roles": "analyst"}))


@pytest.fixture(scope="module")
def no_vault_app(settings):
    return create_app(settings.model_copy(update={"vault_key_file": "", "rate_limits_enabled": False}))


def make_user(owner, world, role="analyst") -> str:
    email = f"mfa-{uuid.uuid4().hex[:10]}@test.novrsoc.invalid"
    with owner.begin() as c:
        devseed.create_user(c, email, PASSWORD, role, world.alpha)
    return email


class Person:
    def __init__(self, app, email):
        self.c = TestClient(app)
        self.email = email
        self.csrf = None

    def sign_in(self):
        r = self.c.post("/api/v1/auth/login", json={"email": self.email, "password": PASSWORD})
        if r.status_code == 200 and r.json().get("csrf_token"):
            self.csrf = r.json()["csrf_token"]
        return r

    def post(self, url, body=None):
        return self.c.post(url, json=body, headers={"X-CSRF-Token": self.csrf or ""})

    def me(self):
        return self.c.get("/api/v1/auth/me")

    def enrol(self, clock_state):
        """Start and confirm enrolment with the code at the current time step; returns (secret, recovery_codes)."""
        r = self.post("/api/v1/auth/mfa/enrol")
        assert r.status_code == 201, r.text
        secret = r.json()["secret"]
        r = self.post("/api/v1/auth/mfa/enrol/confirm", {"code": totp.code_at(secret, clock_state["c"])})
        assert r.status_code == 201, r.text
        return secret, r.json()["recovery_codes"]


def enrolled(app, owner, world, clock_state):
    email = make_user(owner, world)
    p = Person(app, email)
    assert p.sign_in().status_code == 200
    secret, codes = p.enrol(clock_state)
    return email, secret, codes


def challenge(app, email):
    r = Person(app, email).c.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    body = r.json()
    return body


def verify(client, token, **kw):
    return client.post("/api/v1/auth/mfa/verify", json={"challenge_token": token, **kw})


# ------------------------------------------------------------------------------------------------ sign-in
def test_enrolled_account_gets_a_challenge_and_no_session_until_the_code_is_correct(mfa_app, owner, world, clock):
    email, secret, _ = enrolled(mfa_app, owner, world, clock)
    p = Person(mfa_app, email)
    r = p.sign_in()
    body = r.json()
    assert r.status_code == 200 and body["mfa_required"] is True and body["mfa_challenge_token"]
    assert body.get("session") is None and body.get("csrf_token") is None
    assert not p.c.cookies.get("novrsoc_session") and p.me().status_code == 401          # no session exists
    clock["c"] += 1
    r = verify(p.c, body["mfa_challenge_token"], code=totp.code_at(secret, clock["c"]))
    assert r.status_code == 200 and r.json()["session"]["user"]["email"] == email and r.json()["csrf_token"]
    assert p.me().status_code == 200


def test_wrong_code_gives_no_session_and_is_audited(mfa_app, owner, world, clock):
    email, secret, _ = enrolled(mfa_app, owner, world, clock)
    p = Person(mfa_app, email)
    token = p.sign_in().json()["mfa_challenge_token"]
    r = verify(p.c, token, code="000000")
    assert r.status_code == 401 and r.json()["error"]["code"] == "mfa_invalid"
    assert p.me().status_code == 401
    assert any(a["action"] == "MFA_FAILED" and a["actor_label"] == email for a in audit_actions(owner, action="MFA_FAILED"))


def test_totp_code_cannot_be_replayed(mfa_app, owner, world, clock):
    email, secret, _ = enrolled(mfa_app, owner, world, clock)     # enrolment consumed step C0
    clock["c"] = C0 + 1
    p1 = Person(mfa_app, email)
    t1 = p1.sign_in().json()["mfa_challenge_token"]
    code = totp.code_at(secret, C0 + 1)
    assert verify(p1.c, t1, code=code).status_code == 200
    p2 = Person(mfa_app, email)                                    # same code, new challenge: refused
    t2 = p2.sign_in().json()["mfa_challenge_token"]
    assert verify(p2.c, t2, code=code).status_code == 401 and p2.me().status_code == 401
    assert verify(p2.c, t2, code=totp.code_at(secret, C0)).status_code == 401           # an older step is refused too
    clock["c"] = C0 + 2                                            # the next step works
    assert verify(p2.c, t2, code=totp.code_at(secret, C0 + 2)).status_code == 200


def test_enrolment_code_cannot_be_reused_to_sign_in(mfa_app, owner, world, clock):
    email, secret, _ = enrolled(mfa_app, owner, world, clock)
    p = Person(mfa_app, email)
    token = p.sign_in().json()["mfa_challenge_token"]
    assert verify(p.c, token, code=totp.code_at(secret, C0)).status_code == 401        # the step used to confirm enrolment


def test_challenge_token_is_single_use(mfa_app, owner, world, clock):
    email, secret, _ = enrolled(mfa_app, owner, world, clock)
    clock["c"] = C0 + 1
    p = Person(mfa_app, email)
    token = p.sign_in().json()["mfa_challenge_token"]
    assert verify(p.c, token, code=totp.code_at(secret, C0 + 1)).status_code == 200
    other = TestClient(mfa_app)
    clock["c"] = C0 + 2
    assert verify(other, token, code=totp.code_at(secret, C0 + 2)).status_code == 401  # spent token, valid code


def test_unknown_or_malformed_challenge_is_refused(mfa_app):
    c = TestClient(mfa_app)
    assert verify(c, "x" * 40, code="123456").status_code == 401
    assert verify(c, "x" * 5, code="123456").status_code == 422
    assert c.post("/api/v1/auth/mfa/verify", json={"challenge_token": "x" * 40}).status_code == 422   # neither code
    assert c.post("/api/v1/auth/mfa/verify", json={"challenge_token": "x" * 40, "code": "123456", "recovery_code": "AAAAA-BBBBB"}).status_code == 422


def test_five_wrong_codes_void_the_challenge_even_for_the_right_code(mfa_app, owner, world, clock):
    email, secret, _ = enrolled(mfa_app, owner, world, clock)
    clock["c"] = C0 + 1
    p = Person(mfa_app, email)
    token = p.sign_in().json()["mfa_challenge_token"]
    for _ in range(5):
        assert verify(p.c, token, code="000000").status_code == 401
    assert verify(p.c, token, code=totp.code_at(secret, C0 + 1)).status_code == 401
    assert p.me().status_code == 401


def test_challenge_expires(mfa_app, owner, world, clock):
    email, secret, _ = enrolled(mfa_app, owner, world, clock)
    clock["c"] = C0 + 1
    p = Person(mfa_app, email)
    token = p.sign_in().json()["mfa_challenge_token"]
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.users SET mfa_challenge_expires_at = now() - interval '1 second' WHERE email = :e"), {"e": email})
    assert verify(p.c, token, code=totp.code_at(secret, C0 + 1)).status_code == 401


def test_disabled_account_cannot_finish_a_challenge(mfa_app, owner, world, clock):
    email, secret, _ = enrolled(mfa_app, owner, world, clock)
    clock["c"] = C0 + 1
    p = Person(mfa_app, email)
    token = p.sign_in().json()["mfa_challenge_token"]
    with owner.begin() as c:
        c.execute(text("UPDATE novrsoc.users SET status = 'disabled' WHERE email = :e"), {"e": email})
    assert verify(p.c, token, code=totp.code_at(secret, C0 + 1)).status_code == 401 and p.me().status_code == 401


# ------------------------------------------------------------------------------------------------ recovery codes
def test_recovery_code_works_once(mfa_app, owner, world, clock):
    email, secret, codes = enrolled(mfa_app, owner, world, clock)
    assert len(codes) == 10 and len(set(codes)) == 10
    p1 = Person(mfa_app, email)
    t1 = p1.sign_in().json()["mfa_challenge_token"]
    assert verify(p1.c, t1, recovery_code=codes[0]).status_code == 200 and p1.me().status_code == 200
    p2 = Person(mfa_app, email)
    t2 = p2.sign_in().json()["mfa_challenge_token"]
    assert verify(p2.c, t2, recovery_code=codes[0]).status_code == 401                  # spent
    assert verify(p2.c, t2, recovery_code=codes[1].lower()).status_code == 200          # another code, any case
    st = p1.c.get("/api/v1/auth/mfa").json()
    assert st == {"enabled": True, "enrolment_pending": False, "recovery_codes_remaining": 8}


def test_regenerated_recovery_codes_replace_the_old_set(mfa_app, owner, world, clock):
    email, secret, codes = enrolled(mfa_app, owner, world, clock)
    p = Person(mfa_app, email)
    token = p.sign_in().json()["mfa_challenge_token"]
    clock["c"] = C0 + 1
    assert verify(p.c, token, code=totp.code_at(secret, C0 + 1)).status_code == 200
    p.csrf = p.c.cookies.get("novrsoc_csrf")
    clock["c"] = C0 + 2
    r = p.post("/api/v1/auth/mfa/recovery-codes", {"code": totp.code_at(secret, C0 + 2)})
    assert r.status_code == 201
    new = r.json()["recovery_codes"]
    other = Person(mfa_app, email)
    t = other.sign_in().json()["mfa_challenge_token"]
    assert verify(other.c, t, recovery_code=codes[0]).status_code == 401                # the old set is dead
    assert verify(other.c, t, recovery_code=new[0]).status_code == 200


# ------------------------------------------------------------------------------------------------ enrolment rules
def test_enrolment_is_not_active_until_confirmed(mfa_app, owner, world, clock):
    email = make_user(owner, world)
    p = Person(mfa_app, email)
    p.sign_in()
    assert p.post("/api/v1/auth/mfa/enrol").status_code == 201
    assert p.c.get("/api/v1/auth/mfa").json() == {"enabled": False, "enrolment_pending": True, "recovery_codes_remaining": 0}
    again = Person(mfa_app, email)
    r = again.sign_in()
    assert r.json().get("mfa_required") is not True and again.me().status_code == 200   # still password-only
    assert p.post("/api/v1/auth/mfa/enrol/confirm", {"code": "000000"}).status_code == 422
    assert p.c.get("/api/v1/auth/mfa").json()["enabled"] is False


def test_cannot_enrol_again_while_enabled(mfa_app, owner, world, clock):
    email, secret, _ = enrolled(mfa_app, owner, world, clock)
    p = Person(mfa_app, email)
    t = p.sign_in().json()["mfa_challenge_token"]
    clock["c"] = C0 + 1
    assert verify(p.c, t, code=totp.code_at(secret, C0 + 1)).status_code == 200
    p.csrf = p.c.cookies.get("novrsoc_csrf")
    assert p.post("/api/v1/auth/mfa/enrol").status_code == 409


def test_secret_is_stored_encrypted_and_never_in_audit(mfa_app, owner, world, clock):
    email, secret, codes = enrolled(mfa_app, owner, world, clock)
    with owner.connect() as c:
        row = c.execute(text("SELECT mfa_secret_ct, mfa_recovery_hashes FROM novrsoc.users WHERE email = :e"), {"e": email}).one()
        audit_text = json.dumps([dict(a, id=str(a["id"])) for a in audit_actions(owner)], default=str)
    assert secret.encode() not in bytes(row.mfa_secret_ct)
    assert not any(code.replace("-", "") in "".join(row.mfa_recovery_hashes) for code in codes)
    assert secret not in audit_text and not any(code in audit_text for code in codes)


def test_two_users_cannot_use_each_others_secret(mfa_app, owner, world, clock):
    a, secret_a, _ = enrolled(mfa_app, owner, world, clock)
    b, secret_b, _ = enrolled(mfa_app, owner, world, clock)
    clock["c"] = C0 + 1
    pb = Person(mfa_app, b)
    tb = pb.sign_in().json()["mfa_challenge_token"]
    assert verify(pb.c, tb, code=totp.code_at(secret_a, C0 + 1)).status_code == 401
    assert verify(pb.c, tb, code=totp.code_at(secret_b, C0 + 1)).status_code == 200


# ------------------------------------------------------------------------------------------------ disable and revocation
def test_disable_revokes_every_session_and_reports_the_count(mfa_app, owner, world, clock):
    email = make_user(owner, world)
    a, b = Person(mfa_app, email), Person(mfa_app, email)
    assert a.sign_in().status_code == 200 and b.sign_in().status_code == 200           # two live sessions, no MFA yet
    secret, _ = a.enrol(clock)
    assert b.me().status_code == 200                                                    # enabling does not end other sessions
    clock["c"] = C0 + 1
    r = a.post("/api/v1/auth/mfa/disable", {"password": PASSWORD, "code": totp.code_at(secret, C0 + 1)})
    assert r.status_code == 204
    assert a.me().status_code == 401 and b.me().status_code == 401                      # BOTH sessions are gone
    with owner.connect() as c:
        live = c.execute(text("""SELECT count(*) FROM novrsoc.sessions s JOIN novrsoc.users u ON u.id = s.user_id
                                 WHERE u.email = :e AND s.revoked_at IS NULL"""), {"e": email}).scalar()
        u = c.execute(text("""SELECT mfa_enabled_at, mfa_secret_ct, mfa_recovery_hashes FROM novrsoc.users WHERE email = :e"""), {"e": email}).one()
    assert live == 0 and u.mfa_enabled_at is None and u.mfa_secret_ct is None and list(u.mfa_recovery_hashes) == []
    ev = [e for e in audit_actions(owner, action="MFA_DISABLED") if e["actor_label"] == email]
    assert len(ev) == 1 and ev[0]["details"]["sessions_revoked"] == 2
    again = Person(mfa_app, email)
    assert again.sign_in().json().get("mfa_required") is not True and again.me().status_code == 200   # password-only again


def test_disable_needs_the_password_and_a_fresh_code_and_keeps_sessions_on_failure(mfa_app, owner, world, clock):
    email = make_user(owner, world)
    a, b = Person(mfa_app, email), Person(mfa_app, email)
    a.sign_in(); b.sign_in()
    secret, _ = a.enrol(clock)
    clock["c"] = C0 + 1
    assert a.post("/api/v1/auth/mfa/disable", {"password": "wrong-password-123", "code": totp.code_at(secret, C0 + 1)}).status_code == 400
    assert a.post("/api/v1/auth/mfa/disable", {"password": PASSWORD, "code": "000000"}).status_code == 422
    assert a.post("/api/v1/auth/mfa/disable", {"password": PASSWORD, "code": totp.code_at(secret, C0)}).status_code == 422   # replayed step
    assert a.me().status_code == 200 and b.me().status_code == 200
    assert a.c.get("/api/v1/auth/mfa").json()["enabled"] is True


def test_database_refuses_a_disable_for_another_user(mfa_app, owner, app_engine, world, clock):
    """The SECURITY DEFINER functions only act for the signed-in user context, so a compromised caller cannot strip
    another account's second factor (or revoke its sessions) through them."""
    victim, secret, _ = enrolled(mfa_app, owner, world, clock)
    other = make_user(owner, world)
    with owner.connect() as c:
        vid = c.execute(text("SELECT id FROM novrsoc.users WHERE email = :e"), {"e": victim}).scalar()
        oid = c.execute(text("SELECT id FROM novrsoc.users WHERE email = :e"), {"e": other}).scalar()
    for ctx in (None, str(oid)):
        for call in ("SELECT novrsoc.auth_mfa_disable(:v)", "SELECT novrsoc.auth_mfa_accept_totp(:v, 5)",
                     "SELECT novrsoc.auth_mfa_swap_recovery(:v, '{}', '{}')", "SELECT novrsoc.auth_mfa_confirm_enrolment(:v, '{}')",
                     "SELECT novrsoc.auth_mfa_begin_enrolment(:v, 'x'::bytea, 'y'::bytea, 'k')"):
            with pytest.raises(DBAPIError) as exc:
                with app_engine.begin() as c:
                    if ctx:
                        c.execute(text("SELECT set_config('app.user_id', :u, true)"), {"u": ctx})
                    c.execute(text(call), {"v": vid})
            assert "signed-in user context required" in str(exc.value), call
    with owner.connect() as c:
        assert c.execute(text("SELECT mfa_enabled_at IS NOT NULL FROM novrsoc.users WHERE id = :v"), {"v": vid}).scalar() is True


# ------------------------------------------------------------------------------------------------ policy and fail-closed
def test_required_role_without_a_factor_gets_no_session(required_app, owner, world):
    email = make_user(owner, world)                          # analyst, no factor, role is required to have one
    p = Person(required_app, email)
    r = p.sign_in()
    assert r.status_code == 403 and "mfa_enrolment_required" in r.text and p.me().status_code == 401


def test_required_role_with_a_factor_still_signs_in(mfa_app, required_app, owner, world, clock):
    """Enrolment happens before enforcement (a required role gets no password-only session, so it cannot enrol under
    enforcement: the documented bootstrap constraint). Once enrolled, the enforcing app signs the user in normally."""
    email, secret, _ = enrolled(mfa_app, owner, world, clock)
    clock["c"] = C0 + 1
    p = Person(required_app, email)
    token = p.sign_in().json()["mfa_challenge_token"]
    assert verify(p.c, token, code=totp.code_at(secret, C0 + 1)).status_code == 200 and p.me().status_code == 200


def test_missing_vault_key_fails_closed(mfa_app, no_vault_app, owner, world, clock):
    email, secret, _ = enrolled(mfa_app, owner, world, clock)
    clock["c"] = C0 + 1
    p = Person(no_vault_app, email)
    token = p.sign_in().json()["mfa_challenge_token"]       # the challenge itself needs no secret
    r = verify(p.c, token, code=totp.code_at(secret, C0 + 1))
    assert r.status_code == 503 and p.me().status_code == 401
    assert verify(p.c, token, recovery_code="AAAAA-BBBBB").status_code == 401


def test_enrolment_without_a_vault_is_refused(no_vault_app, owner, world):
    p = Person(no_vault_app, make_user(owner, world))
    p.sign_in()
    r = p.post("/api/v1/auth/mfa/enrol")
    assert r.status_code == 503 and r.json()["error"]["code"] == "mfa_unavailable" and "otpauth" not in r.text
    assert p.c.get("/api/v1/auth/mfa").json()["enrolment_pending"] is False


def test_mfa_routes_need_a_session(mfa_app):
    c = TestClient(mfa_app)
    for path in ("/api/v1/auth/mfa/enrol", "/api/v1/auth/mfa/enrol/confirm", "/api/v1/auth/mfa/recovery-codes", "/api/v1/auth/mfa/disable"):
        assert c.post(path, json={"code": "123456", "password": "x"}).status_code in (401, 403)
    assert c.get("/api/v1/auth/mfa").status_code == 401


def test_mfa_rate_limit_applies(settings, vault_file):
    app = create_app(settings.model_copy(update={"vault_key_file": vault_file, "rate_limits_enabled": True}))
    c = TestClient(app, client=("198.51.100.77", 50000))
    codes = [verify(c, "x" * 40, code="123456").status_code for _ in range(22)]
    assert codes[0] == 401 and 429 in codes


def test_login_rate_limit_applies_per_address(settings, owner, world):
    app = create_app(settings.model_copy(update={"rate_limits_enabled": True}))
    c = TestClient(app, client=("198.51.100.88", 50001))
    email = make_user(owner, world)
    # The limit is a fixed 5-minute window (30 hits). If a window boundary falls inside this test the count restarts, so keep
    # going (at most two windows' worth) until the first refusal; it must never come before the 31st attempt.
    seen = []
    while len(seen) < 64 and (not seen or seen[-1] != 429):
        seen.append(c.post("/api/v1/auth/login", json={"email": email, "password": "wrong-password-xyz"}).status_code)
    assert seen[0] == 401 and seen[-1] == 429 and 429 not in seen[:30]
