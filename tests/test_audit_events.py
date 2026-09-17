"""The auth audit wire format.

These records are read by a machine, not a person: xb500.opteryx selects
`jsonPayload.severity == "AUDIT"` out of the log stream and
`ops.auth_events_ingest` projects the `auth.%` subset into typed columns. That
makes three things below contractual rather than stylistic - the severity
string, the `auth.` prefix, and the field names - and each has a test that says
which side of the fleet would break.

The last group is the one that matters most: emission must never be able to
fail an authentication.
"""

import io
import json
import logging

import pytest

from app import audit


@pytest.fixture
def emitted(monkeypatch):
    """Every audit record this test emits, parsed.

    NOT `capsys` or `capfd`. The audit handler binds its stream when the logger
    is first configured - at import - so a capture installed afterwards never
    sees the writes, whichever level it works at. Redirecting the handler's own
    stream is the only way to observe it, and it has the side benefit of
    exercising the real handler and formatter rather than a stand-in for them.
    """
    buffer = io.StringIO()
    for handler in audit.logger.handlers:
        if isinstance(handler, logging.StreamHandler):
            monkeypatch.setattr(handler, "stream", buffer)

    def records():
        parsed = []
        for line in buffer.getvalue().splitlines():
            try:
                payload = json.loads(line)
            except ValueError:
                # An ordinary log record on the same logger is not an audit
                # record; a test that choked on one would be asserting about
                # the logging configuration rather than about this module.
                continue
            if isinstance(payload, dict) and payload.get("severity") == "AUDIT":
                parsed.append(payload)
        return parsed

    return records


# ---------------------------------------------------------------------------
# the wire format
# ---------------------------------------------------------------------------


def test_the_severity_discriminator_is_stamped(emitted):
    """"AUDIT" is deliberately NOT a Cloud Logging severity: an unrecognised
    value survives in jsonPayload instead of being lifted onto the LogEntry and
    deleted, which is the whole selector. Without it the record lands in
    `ops.stdout_log` and never reaches `ops.audit_log`."""
    audit.emit_sign_in("penny", audit.METHOD_GOOGLE)

    assert emitted()[0]["severity"] == "AUDIT"


def test_every_event_carries_the_auth_prefix():
    """`ops.auth_events_ingest` selects on `event LIKE 'auth.%'`. An event
    without the prefix is emitted, stored in `ops.audit_log`, and invisible to
    the table that exists to count it."""
    for value in (
        audit.EVENT_SIGN_IN,
        audit.EVENT_TOKEN_REFRESHED,
        audit.EVENT_SIGN_IN_FAILED,
        audit.EVENT_SIGN_OUT,
        audit.EVENT_ACCOUNT_CREATED,
    ):
        assert value.startswith("auth.")


def test_the_emission_time_is_not_called_timestamp(emitted):
    """Cloud Logging lifts `time`/`timestamp` onto the LogEntry and REMOVES
    them from the payload, so our own instant has to be called something else.
    Same key opteryx_catalog.audit uses."""
    audit.emit_sign_in("penny", audit.METHOD_GOOGLE)
    record = emitted()[0]

    assert audit.EVENT_TIME_KEY == "event_time"
    assert record["event_time"]
    assert "timestamp" not in record and "time" not in record


def test_no_boolean_is_emitted(emitted):
    """The derived table extracts with `->>`, which yields text. A boolean
    would need a cast back, and that cast is quietly NULL when it is wrong."""
    audit.emit_sign_in("penny", audit.METHOD_GOOGLE)
    audit.emit_sign_in("penny", audit.METHOD_REFRESH, new_session=False)
    audit.emit_sign_in_failure(audit.METHOD_CLIENT_CREDENTIALS, reason="bad_secret")
    audit.emit_sign_out("penny", sessions_revoked=2)

    for record in emitted():
        for key, value in record.items():
            assert not isinstance(value, bool), key


# ---------------------------------------------------------------------------
# what the events mean
# ---------------------------------------------------------------------------


def test_a_refresh_is_not_a_sign_in(emitted):
    """Counting refreshes as sign-ins would make an idle browser tab look like
    a returning user, and the busiest "user" on any chart would be whichever
    client refreshes most often."""
    audit.emit_sign_in("penny", audit.METHOD_REFRESH, new_session=False)

    assert emitted()[0]["event"] == audit.EVENT_TOKEN_REFRESHED


def test_an_arrival_is_a_sign_in(emitted):
    audit.emit_sign_in("penny", audit.METHOD_GOOGLE)

    assert emitted()[0]["event"] == audit.EVENT_SIGN_IN


def test_a_failure_without_a_principal_has_no_subject(emitted):
    """The submitted client_id is attacker-controlled. Writing it into the
    subject column would let anyone put arbitrary values in the audit table."""
    audit.emit_sign_in_failure(audit.METHOD_CLIENT_CREDENTIALS, reason="unknown_client")

    assert emitted()[0]["subject"] is None


def test_a_failure_against_a_known_principal_names_it(emitted):
    """Established and then refused is a different fact from never established,
    and only the first one has a subject to name."""
    audit.emit_sign_in_failure(
        audit.METHOD_CLIENT_CREDENTIALS, reason="bad_secret", client_id="penny"
    )
    record = emitted()[0]

    assert record["subject"] == "penny"
    assert record["reason"] == "bad_secret"


def test_null_fields_are_kept_rather_than_dropped(emitted):
    """A key that comes and goes makes `json_payload->>'x'` NULL for two
    different reasons - not set, and not applicable - which are not the same
    answer."""
    audit.emit_sign_out("penny")
    record = emitted()[0]

    assert "method" in record and record["method"] is None


def test_no_email_address_is_emitted(emitted):
    """The subject is the username, the same principal the catalog audit calls
    `author` and billing calls `actor`. Every question this table answers is a
    count, and a count does not need to name anyone twice."""
    audit.emit_sign_in("penny", audit.METHOD_GOOGLE, detail={"credential": "pat"})

    assert "email" not in json.dumps(emitted()[0])


# ---------------------------------------------------------------------------
# auditing must never break authentication
# ---------------------------------------------------------------------------


def test_an_emission_failure_does_not_propagate(monkeypatch):
    """Losing a row from a usage chart is not a reason to refuse someone a
    token. This is the whole reason the `except` in `_emit` is broad."""

    def explode(*args, **kwargs):
        raise RuntimeError("log sink is down")

    monkeypatch.setattr(audit.logger, "audit", explode)

    audit.emit_sign_in("penny", audit.METHOD_GOOGLE)
    audit.emit_sign_in_failure(audit.METHOD_GOOGLE, reason="whatever")
    audit.emit_sign_out("penny")


def test_an_unserialisable_detail_does_not_propagate(monkeypatch):
    """`detail` is caller-supplied. A value json cannot render must not surface
    as a 500 on the sign-in path."""

    class Unrenderable:
        def __repr__(self):
            raise RuntimeError("no")

    audit.emit_sign_in("penny", audit.METHOD_GOOGLE, detail={"x": Unrenderable()})
