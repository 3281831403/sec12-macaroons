"""Public smoke tests for macaroon authorization."""

from __future__ import annotations

import datetime

import pytest

from macaroon import (
    STAGES,
    attenuate,
    authorize,
    caveat_predicate,
    compute_signature,
    discharge,
    parse_macaroon,
    satisfy_context,
    verify_root,
)

KEY = "root-secret"
NOW = datetime.datetime(2026, 6, 1, 0, 0, 0)
CONTEXT = {"account": "alice", "resource": "orders", "now": NOW}
ACCOUNT = "account = alice"
LIMIT = "time < 2026-12-31T00:00:00Z"
RESOURCES = "resource in [orders, reports]"
THIRDPARTY = "thirdparty = d-001"


def macaroon(identifier="m-001", caveats=(), location="https://auth.example.org", key=KEY):
    signature = compute_signature(identifier, caveats, key)
    return "|".join(["M1", location, identifier, signature, *caveats])


def test_macaroon_shape_and_signature_format() -> None:
    parsed = parse_macaroon(macaroon(caveats=(ACCOUNT,)))
    assert parsed["location"] == "https://auth.example.org"
    assert parsed["identifier"] == "m-001"
    assert len(parsed["signature"]) == 64
    assert parsed["caveats"] == (ACCOUNT,)
    token = macaroon(caveats=(ACCOUNT,))
    for broken in (
        token.replace("M1", "M2"),
        token.replace(parsed["signature"], parsed["signature"][:32]),
        macaroon(identifier="bad id"),
        macaroon(location="http://auth.example.org"),
        macaroon(identifier="m-001", caveats=tuple(["account = a"] * 9)),
        "M1|https://auth.example.org|m-001",
    ):
        with pytest.raises(ValueError):
            parse_macaroon(broken)


def test_caveat_predicates() -> None:
    assert caveat_predicate(ACCOUNT)["kind"] == "account"
    assert caveat_predicate(LIMIT)["value"] == datetime.datetime(2026, 12, 31)
    assert caveat_predicate(RESOURCES)["value"] == ("orders", "reports")
    assert caveat_predicate(THIRDPARTY)["value"] == "d-001"
    for broken in (
        "account = bad name!",
        "account = alice ",
        "time < 2026-12-31T00:00:00+08:00",
        "resource in [orders, orders]",
        "resource in [reports, orders]",
        "resource in []",
        "thirdparty = bad id",
        "scope = read",
        ACCOUNT + "|extra",
    ):
        with pytest.raises(ValueError):
            caveat_predicate(broken)


def test_attenuation_only_appends_and_reorders_invalidate() -> None:
    base = parse_macaroon(macaroon(caveats=(ACCOUNT,)))
    narrowed = attenuate(base, RESOURCES, KEY)
    assert narrowed["caveats"] == (ACCOUNT, RESOURCES)
    assert verify_root(narrowed, KEY)["state"] == "ok"
    assert narrowed["signature"] != base["signature"]
    swapped = "|".join(["M1", "https://auth.example.org", "m-001",
                        compute_signature("m-001", (ACCOUNT, RESOURCES), KEY),
                        RESOURCES, ACCOUNT])
    assert verify_root(parse_macaroon(swapped), KEY)["reason"] == "signature_mismatch"
    unsigned = macaroon(caveats=(ACCOUNT,)).replace(
        "|" + compute_signature("m-001", (ACCOUNT,), KEY),
        "|" + compute_signature("m-001", (ACCOUNT,), KEY) + "|" + RESOURCES,
    )
    assert verify_root(parse_macaroon(unsigned), KEY)["reason"] == "signature_mismatch"
    full = parse_macaroon(macaroon(caveats=tuple([ACCOUNT] * 8)))
    with pytest.raises(ValueError):
        attenuate(full, RESOURCES, KEY)


def test_discharge_and_context() -> None:
    token = macaroon(caveats=(ACCOUNT, THIRDPARTY))
    GOOD = {"d-001": macaroon(identifier="d-001", caveats=(ACCOUNT,))}
    assert discharge((ACCOUNT, THIRDPARTY), GOOD, KEY)["state"] == "ok"
    assert discharge((THIRDPARTY,), {}, KEY)["reason"] == "missing_discharge"
    assert discharge((THIRDPARTY,), {"d-001": macaroon(identifier="d-002")}, KEY)[
        "reason"
    ] == "wrong_discharge"
    assert discharge((THIRDPARTY,), {"d-001": "{bad"}, KEY)["reason"] == "malformed_discharge"
    nested = {"d-001": macaroon(identifier="d-001", caveats=(THIRDPARTY,))}
    assert discharge((THIRDPARTY,), nested, KEY)["reason"] == "nested_discharge"
    assert satisfy_context((ACCOUNT, RESOURCES), CONTEXT)["state"] == "ok"
    assert satisfy_context((ACCOUNT,), dict(CONTEXT, account="bob"))["reason"] == (
        "account_mismatch"
    )
    assert satisfy_context((RESOURCES,), dict(CONTEXT, resource="secrets"))["reason"] == (
        "resource_denied"
    )
    edge = {"now": datetime.datetime(2026, 12, 31), "account": "alice"}
    assert satisfy_context((LIMIT,), edge)["reason"] == "time_expired"
    assert satisfy_context((LIMIT,), dict(edge, now=NOW))["state"] == "ok"
    assert authorize(token, KEY, CONTEXT, GOOD)["state"] == "accepted"


def test_authorize_walks_every_stage() -> None:
    token = macaroon(caveats=(ACCOUNT, RESOURCES, THIRDPARTY))
    GOOD = {"d-001": macaroon(identifier="d-001", caveats=(ACCOUNT,))}
    accepted = authorize(token, KEY, CONTEXT, GOOD)
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "context"
    assert accepted["stages"] == list(STAGES)
    assert accepted["identifier"] == "m-001"
    assert accepted["caveats"] == (ACCOUNT, RESOURCES, THIRDPARTY)
    assert authorize(token, KEY, CONTEXT, GOOD) == accepted
    wrong_root = authorize(macaroon(caveats=(ACCOUNT,)), "other-secret", CONTEXT)
    assert wrong_root["stage"] == "root"
    assert wrong_root["reason"] == "signature_mismatch"
    assert wrong_root["stages"] == ["parse", "root"]
    assert wrong_root["identifier"] == ""
    missing = authorize(token, KEY, CONTEXT, {})
    assert missing["stage"] == "discharge"
    assert missing["reason"] == "missing_discharge"
    assert missing["stages"] == ["parse", "root", "caveat", "discharge"]
    assert missing["caveats"] == ()
    refused = authorize(token, KEY, dict(CONTEXT, account="bob"), GOOD)
    assert refused["stage"] == "context"
    assert refused["reason"] == "account_mismatch"
    assert refused["stages"] == ["parse", "root", "caveat", "discharge", "context"]