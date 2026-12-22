"""Sudo mode: the emailed code, the session it is bound to, and who cannot use it."""

import copy
import datetime
import logging
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import jwt
import pytest
from conftest import patch_core_symbol
from fastapi.testclient import TestClient
from google.api_core.exceptions import AlreadyExists
from google.api_core.exceptions import FailedPrecondition
from google.api_core.exceptions import NotFound

from app import audit
from app import core
from app import sudo
from app.auth.refresh_tokens import create_refresh_token
from app.auth.refresh_tokens import revoke_refresh_token
from app.email.mailersend import EmailNotSent
from app.firestore_paths import identities_ref
from app.firestore_paths import refresh_token_ref
from app.main import service

UTC = datetime.timezone.utc


class Ref:
    """A document that enforces preconditions, as Firestore does."""

    def __init__(self, db, path):
        self.db, self.path, self.id = db, path, path[-1]
        self.reference = self

    def collection(self, name):
        return Collection(self.db, (*self.path, name))

    def get(self):
        with self.db.lock:
            data, version = self.db.docs.get(self.path, (None, None))
            data = copy.deepcopy(data)
        return SimpleNamespace(
            exists=data is not None, to_dict=lambda: data, update_time=version, id=self.id,
            reference=self,
        )

    def _write(self, data):
        self.db.version += 1
        self.db.docs[self.path] = (copy.deepcopy(data), self.db.version)

    def set(self, data):
        with self.db.lock:
            self._write(data)

    def create(self, data):
        with self.db.lock:
            if self.path in self.db.docs:
                raise AlreadyExists("exists")
            self._write(data)

    def update(self, data, option=None):
        with self.db.lock:
            if self.path not in self.db.docs:
                raise NotFound("missing")
            current, version = self.db.docs[self.path]
            if option is not None and option != version:
                raise FailedPrecondition("changed")
            self._write({**current, **data})

    def delete(self):
        with self.db.lock:
            self.db.docs.pop(self.path, None)


class Collection:
    def __init__(self, db, path, match=()):
        self.db, self.path, self.match = db, path, match

    def document(self, doc_id):
        return Ref(self.db, (*self.path, doc_id))

    def where(self, field, _op, value):
        return Collection(self.db, self.path, (*self.match, (field, value)))

    def stream(self):
        for path in [p for p in self.db.docs if p[:-1] == self.path]:
            snap = Ref(self.db, path).get()
            if all(snap.to_dict().get(field) == value for field, value in self.match):
                yield snap


class Db:
    def __init__(self):
        self.docs, self.version, self.lock = {}, 0, threading.Lock()

    def collection(self, name):
        return Collection(self, (name,))

    def write_option(self, last_update_time):
        return last_update_time


class World:
    def __init__(self, db, clock, sent, events):
        self.db, self.clock, self.sent, self.events = db, clock, sent, events
        self.client = TestClient(service)

    def sign_in(self, who="alice", session="s1", idp="google"):
        identities_ref(self.db, who).document(idp).set(
            {"provider": idp, "email": f"{who}@example.com"}
        )
        self.refresh, _ = create_refresh_token(who, idp=idp, session_id=session)
        token, _ = core.create_access_token(who, "https://authenticate.opteryx.app", session_id=session)
        return token

    def call(self, method, path, token, **kw):
        return self.client.request(
            method, f"/sudo{path}", headers={"Authorization": f"Bearer {token}"}, **kw
        )

    def ask(self, token, **body):
        return self.call("POST", "/request", token, json=body)

    def answer(self, token, code):
        return self.call("POST", "/verify", token, json={"code": code})

    def code(self):
        return self.sent[-1][1]

    def wrong(self):
        return "000000" if self.code() != "000000" else "111111"


def claims(token):
    return jwt.decode(token, options={"verify_signature": False})


def error(response):
    return response.json()["detail"]["error"]


@pytest.fixture
def world(monkeypatch):
    db, sent, events = Db(), [], []
    clock = SimpleNamespace(now=1_800_000_000.0)
    patch_core_symbol(monkeypatch, "_get_accounts_firestore_client", lambda: db)
    patch_core_symbol(monkeypatch, "_get_client_record", lambda cid: {"status": "active"})
    patch_core_symbol(monkeypatch, "_lookup_billing_membership", lambda who: None)
    monkeypatch.setattr(core, "_get_firestore_catalogs_client", lambda: None)
    patch_core_symbol(monkeypatch, "fetch_policies_for_principal", lambda **kw: [])
    monkeypatch.setattr(sudo, "send_sudo_code", lambda to, code, minutes: sent.append((to, code)))
    monkeypatch.setattr(audit, "_emit", lambda event, **f: events.append((event, f)))
    # Offset from the real clock, so tokens stay valid while codes and grants age.
    import time

    start = time.time()
    clock.now = start
    monkeypatch.setattr(sudo, "time", SimpleNamespace(time=lambda: clock.now))
    return World(db, clock, sent, events)


def test_the_whole_way_in_and_out(world):
    token = world.sign_in()
    assert "sudo_until" not in claims(token)
    assert world.call("GET", "", token).json() == {"state": "off", "send_to": "a****@example.com"}

    asked = world.ask(token, action="DROP").json()
    assert asked["state"] == "code_sent"
    assert asked["sent_to"] == "a****@example.com"
    assert world.sent[0][0] == "alice@example.com"
    # Any other prompt, in any tab of this session, now goes straight to the code.
    assert world.call("GET", "", token).json() == asked

    entered = world.answer(token, world.code())
    assert entered.status_code == 200
    until = entered.json()["sudo_until"]
    assert until == int(world.clock.now) + 15 * 60
    elevated = claims(entered.json()["access_token"])
    assert (elevated["sudo_until"], elevated["sid"], elevated["sub"]) == (until, "s1", "alice")
    assert world.call("GET", "", token).json() == {"state": "on", "sudo_until": until}

    left = world.call("DELETE", "", token)
    assert "sudo_until" not in claims(left.json()["access_token"])
    assert world.call("GET", "", token).json() == {"state": "off", "send_to": "a****@example.com"}
    assert [e for e, _ in world.events if e.startswith("sudo.")] == [
        "sudo.requested", "sudo.granted", "sudo.exited",
    ]
    assert world.events[-3][1]["action"] == "DROP"


def test_a_browser_sign_in_gives_a_token_tied_to_its_session(world):
    from app.routes.auth import _complete_google_sign_in

    world.sign_in()
    world.db.collection("clients").document("alice").set({"status": "active"})
    request = SimpleNamespace(headers={}, client=None, cookies={})
    page = _complete_google_sign_in(request, "g-1", "alice@example.com", None, False)
    access, refresh = re.findall(r"token=' \+ '([^']+)'", page.body.decode())
    assert claims(access)["sid"] == claims(refresh)["jti"]
    assert world.ask(access).status_code == 200


def _refresh(world):
    response = world.client.post(
        "/token", data={"grant_type": "refresh_token", "refresh_token": world.refresh}
    )
    assert response.status_code == 200, response.text
    world.refresh = response.json()["refresh_token"]
    return claims(response.json()["access_token"])


def test_sudo_mode_survives_a_token_refresh_and_stops_after_exit(world):
    token = world.sign_in()
    world.ask(token)
    until = world.answer(token, world.code()).json()["sudo_until"]
    assert _refresh(world)["sudo_until"] == until
    assert _refresh(world)["sid"] == "s1"
    world.call("DELETE", "", token)
    assert "sudo_until" not in _refresh(world)


def test_a_token_minted_after_sudo_mode_ran_out_does_not_carry_it(world):
    token = world.sign_in()
    refresh_token_ref(world.db, "alice", "s1").update({"sudo-until": int(world.clock.now) - 1})
    assert "sudo_until" not in _refresh(world)
    assert world.call("GET", "", token).json() == {"state": "off", "send_to": "a****@example.com"}


def test_a_code_expires(world):
    token = world.sign_in()
    world.ask(token)
    world.clock.now += 10 * 60 + 1
    assert world.call("GET", "", token).json() == {"state": "off", "send_to": "a****@example.com"}
    assert error(world.answer(token, world.code())) == "no_code"


def test_a_code_works_once(world):
    token = world.sign_in()
    world.ask(token)
    assert world.answer(token, world.code()).status_code == 200
    assert error(world.answer(token, world.code())) == "no_code"


def test_a_new_code_replaces_the_old_one(world):
    token = world.sign_in()
    world.ask(token)
    first = world.code()
    world.clock.now += 61
    world.ask(token)
    if first != world.code():
        assert error(world.answer(token, first)) == "wrong_code"
    assert world.answer(token, world.code()).status_code == 200


def test_five_wrong_answers_use_the_code_up(world):
    token = world.sign_in()
    world.ask(token)
    answers = [world.answer(token, world.wrong()) for _ in range(5)]
    assert [a.json()["detail"].get("attempts_left") for a in answers] == [4, 3, 2, 1, None]
    assert error(world.answer(token, world.code())) == "no_code"


def test_parallel_answers_cannot_get_more_than_five_guesses(world, monkeypatch):
    world.sign_in()
    sudo.request_code("alice", "s1")
    guessed = []
    monkeypatch.setattr(sudo, "_WRITE_TRIES", 200)

    def guess(_):
        try:
            sudo.verify_code("alice", "s1", world.wrong())
        except sudo.SudoError as exc:
            guessed.append(exc.body)

    with ThreadPoolExecutor(20) as pool:
        list(pool.map(guess, range(20)))
    # Four answers say how many are left, once each; the fifth uses the code up.
    assert sorted(g["attempts_left"] for g in guessed if "attempts_left" in g) == [1, 2, 3, 4]
    assert len(guessed) == 20
    with pytest.raises(sudo.SudoError):
        sudo.verify_code("alice", "s1", world.code())


def test_codes_are_a_minute_apart_and_five_an_hour(world):
    token = world.sign_in()
    assert world.ask(token).status_code == 200
    refused = world.ask(token)
    assert (refused.status_code, error(refused)) == (429, "too_many_codes")
    assert refused.json()["detail"]["retry_after"] == 60
    for _ in range(4):
        world.clock.now += 61
        assert world.ask(token).status_code == 200
    world.clock.now += 61
    assert world.ask(token).status_code == 429
    # A fresh sign-in is the same person.
    again = world.sign_in(session="s2")
    assert world.ask(again).status_code == 429
    world.clock.now += 3600
    assert world.ask(again).status_code == 200


def test_a_code_is_no_use_to_another_person_or_another_session(world):
    alice = world.sign_in("alice", "s1")
    other_browser = world.sign_in("alice", "s2")
    bob = world.sign_in("bob", "s3")
    world.ask(alice)
    for token in (other_browser, bob):
        assert error(world.answer(token, world.code())) == "no_code"
        assert world.call("GET", "", token).json()["state"] == "off"
    # ...and their tries cost alice nothing.
    assert world.answer(alice, world.code()).status_code == 200
    assert world.call("GET", "", other_browser).json()["state"] == "off"


def test_a_session_id_from_somebody_else_finds_nothing(world):
    world.sign_in("alice", "s1")
    forged, _ = core.create_access_token("bob", "https://authenticate.opteryx.app", session_id="s1")
    assert world.ask(forged).status_code == 401
    assert world.sent == []


def _machine_token():
    from app.routes.token import _mint_machine_token

    return _mint_machine_token("alice")["access_token"]


def _oauth_app_token():
    return core.create_access_token("app", "https://authenticate.opteryx.app", subject="alice")[0]


@pytest.mark.parametrize("mint", [_machine_token, _oauth_app_token])
def test_machine_credentials_and_oauth_apps_cannot_enter(world, mint):
    world.sign_in("alice", "s1")
    token = mint()
    assert "sid" not in claims(token)
    for response in (
        world.ask(token),
        world.answer(token, "123456"),
        world.call("GET", "", token),
        world.call("DELETE", "", token),
    ):
        assert (response.status_code, error(response)) == (403, "sudo_unavailable")
    assert world.sent == []


def test_a_refresh_token_is_not_accepted(world):
    world.sign_in()
    assert error(world.ask(world.refresh)) == "sudo_unavailable"


def test_signing_out_ends_sudo_mode(world):
    token = world.sign_in()
    world.ask(token)
    world.answer(token, world.code())
    revoke_refresh_token("alice", "s1")
    assert world.call("GET", "", token).status_code == 401
    assert world.answer(token, world.code()).status_code == 401


def test_an_email_that_fails_is_reported_and_not_counted(world, monkeypatch):
    token = world.sign_in()
    working = sudo.send_sudo_code

    def fail(*_):
        raise EmailNotSent("provider answered 500")

    monkeypatch.setattr(sudo, "send_sudo_code", fail)
    for _ in range(6):
        response = world.ask(token)
        assert (response.status_code, error(response)) == (503, "code_not_sent")
    assert world.call("GET", "", token).json() == {"state": "off", "send_to": "a****@example.com"}
    monkeypatch.setattr(sudo, "send_sudo_code", working)
    assert world.ask(token).status_code == 200


def test_nothing_to_send_to_is_said(world):
    token = world.sign_in()
    identities_ref(world.db, "alice").document("google").set({"provider": "google"})
    assert world.call("GET", "", token).json() == {"state": "off", "send_to": None}
    assert error(world.ask(token)) == "no_email"


def test_the_code_is_never_stored_logged_or_audited(world, caplog):
    token = world.sign_in()
    with caplog.at_level(logging.DEBUG):
        world.ask(token)
        world.answer(token, world.wrong())
        stored = repr(world.db.docs)
        world.answer(token, world.code())
    for text in (stored, repr(world.events), caplog.text):
        assert world.code() not in text


@pytest.mark.parametrize("code", ["12345", "1234567", "abcdef", "", "١٢٣٤٥٦"])
def test_only_six_digits_are_an_answer(world, code):
    token = world.sign_in()
    world.ask(token)
    assert world.answer(token, code).status_code == 422


class TestSending:
    @pytest.fixture(autouse=True)
    def _key(self, monkeypatch):
        from app.email import mailersend

        monkeypatch.setattr(mailersend.secret_store, "get_secret_value", lambda name: "key")
        self.mail = mailersend

    def test_accepted(self, monkeypatch):
        posted = []
        monkeypatch.setattr(
            self.mail.requests, "post",
            lambda url, **kw: posted.append(kw["json"]) or SimpleNamespace(status_code=202),
        )
        self.mail.send_sudo_code("a@example.com", "123456", 10)
        assert "123456" in posted[0]["text"]
        assert "123456" not in posted[0]["subject"]  # subjects show on a lock screen

    def test_refused_and_unreachable_both_raise(self, monkeypatch):
        monkeypatch.setattr(
            self.mail.requests, "post", lambda url, **kw: SimpleNamespace(status_code=422)
        )
        with pytest.raises(EmailNotSent):
            self.mail.send_sudo_code("a@example.com", "123456", 10)

        def boom(url, **kw):
            raise self.mail.requests.Timeout("slow")

        monkeypatch.setattr(self.mail.requests, "post", boom)
        with pytest.raises(EmailNotSent):
            self.mail.send_sudo_code("a@example.com", "123456", 10)

    def test_no_key_raises(self, monkeypatch):
        monkeypatch.setattr(self.mail.secret_store, "get_secret_value", lambda name: None)
        with pytest.raises(EmailNotSent):
            self.mail.send_sudo_code("a@example.com", "123456", 10)
