"""Macaroon authorization chains with caveats and discharges.

Contract (sec12-macaroons):

A macaroon is a pipe separated record::

    M1 | https://<host> | <identifier> | <signature> [| <caveat> ...]

* The first field is the fixed marker ``M1``.
* The second field is a host address beginning with ``https://``.
* The third field is an identifier of one to sixty four characters drawn
  from letters, digits, underscore and hyphen.
* The fourth field is the sixty four character lowercase hex signature.
* At most eight additional conditions (caveats) follow.

The signature is an HMAC-SHA256 fold under the root key: first over the
identifier, then once per caveat in appearance order, using the previous
digest as the HMAC key.  Reordering, changing, adding or removing any
caveat changes the digest; attenuation may only append a caveat and must
recompute the signature.

Caveats are exactly one of four predicates, with the exact textual forms
used by the contract::

    account = <name>            # [A-Za-z0-9._-]{1,64}, single spaces around '='
    time < <YYYY-MM-DDTHH:MM:SSZ>   # strict upper bound; now == limit is expired
    resource in [<member>, ...] # 1..8 members, [a-z][a-z0-9-]{1,31},
                                # lexically strictly increasing, no duplicates
    thirdparty = <identifier>   # names another macaroon

A third party caveat names another credential which must exist in the
discharge store, carry the same identifier, verify under the root key and
must not itself contain a third party caveat (no further references).

Authorization walks five stages in order: parse, root signature, caveat
grammar, discharge and context.  A refusal stops at the stage that failed,
reports the walked prefix including that stage, and hands back neither an
identifier nor caveats.  The whole flow is deterministic: the same input
always yields the same result.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import re

ERROR = "invalid macaroon"

STAGES = ("parse", "root", "caveat", "discharge", "context")
MARKER = "M1"
MAX_CAVEATS = 8
MAX_RESOURCE_ITEMS = 8

# Exact lexical forms mandated by the contract.  ``fullmatch`` anchors both
# ends so no surrounding whitespace or extra characters can slip through.
SIG_PATTERN = re.compile(r"[0-9a-f]{64}")
NAME_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,64}")
ID_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}")
LOCATION_PATTERN = re.compile(r"https://[a-z0-9.-]{3,253}")
UTC_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
RESOURCE_PATTERN = re.compile(r"[a-z][a-z0-9-]{1,31}")

# A legal caveat is at most ~283 characters (eight maximal resource
# members); the cap only guards against pathological inputs and stays well
# above every contractually legal form.
CAVEAT_LIMIT = 512
TEXT_LIMIT = 4000
LOCATION_LIMIT = 253
ID_LIMIT = 64


def _text(value, limit):
    """Coerce ``value`` to a pure ASCII ``str`` bounded by ``limit``."""
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _parse_utc(text):
    """Parse the strict ``YYYY-MM-DDTHH:MM:SSZ`` form into a naive UTC datetime."""
    if not UTC_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(ERROR) from exc


# Backwards-compatible private alias for the time parser.
_utc = _parse_utc


def caveat_predicate(text):
    """Parse one caveat into a predicate dictionary.

    Raises ``ValueError`` for anything that is not exactly one of the four
    contracted predicate forms.
    """
    body = _text(text, CAVEAT_LIMIT)
    if "|" in body:
        # The pipe is the record separator and can never belong to a caveat.
        raise ValueError(ERROR)

    # 1. Account equality.  The literal prefix fixes the single spaces on
    # both sides of '='; the remainder must be the account name in full.
    account_prefix = "account = "
    if body.startswith(account_prefix):
        name = body[len(account_prefix):]
        if not NAME_PATTERN.fullmatch(name):
            raise ValueError(ERROR)
        return {"kind": "account", "key": "account", "value": name}

    # 2. Strict time upper bound in Zulu form.
    time_prefix = "time < "
    if body.startswith(time_prefix):
        moment = _parse_utc(body[len(time_prefix):])
        return {"kind": "time", "key": "time", "value": moment}

    # 3. Resource membership list: 1..8 members, each 2..32 chars starting
    #    with a lowercase letter, lexically strictly increasing and unique.
    resource_prefix = "resource in ["
    if body.startswith(resource_prefix):
        if not body.endswith("]"):
            raise ValueError(ERROR)
        inner = body[len(resource_prefix):-1]
        items = tuple(item.strip() for item in inner.split(","))
        if not 1 <= len(items) <= MAX_RESOURCE_ITEMS:
            raise ValueError(ERROR)
        for item in items:
            if not RESOURCE_PATTERN.fullmatch(item):
                raise ValueError(ERROR)
        # Adjacent strict comparison rejects both disorder and duplicates.
        if any(left >= right for left, right in zip(items, items[1:])):
            raise ValueError(ERROR)
        return {"kind": "resource", "key": "resource", "value": items}

    # 4. Third party release naming another credential's identifier.
    thirdparty_prefix = "thirdparty = "
    if body.startswith(thirdparty_prefix):
        identifier = body[len(thirdparty_prefix):]
        if not ID_PATTERN.fullmatch(identifier):
            raise ValueError(ERROR)
        return {"kind": "thirdparty", "key": "thirdparty", "value": identifier}

    raise ValueError(ERROR)


def compute_signature(identifier, caveats, key):
    """Fold the identifier and every caveat, in order, under the root key.

    The first digest is HMAC-SHA256(root key, identifier).  Each caveat then
    folds in as HMAC-SHA256(previous digest, raw caveat text).  The returned
    value is the lowercase hex digest.
    """
    key_bytes = str(key).encode("utf-8")
    digest = hmac.new(
        key_bytes,
        _text(identifier, ID_LIMIT).encode("ascii"),
        hashlib.sha256,
    ).digest()
    for caveat in caveats:
        digest = hmac.new(
            digest,
            _text(caveat, CAVEAT_LIMIT).encode("ascii"),
            hashlib.sha256,
        ).digest()
    return digest.hex()


def parse_macaroon(text):
    """Read one macaroon record and enforce its structural contract.

    Shape only: caveat *grammar* is enforced later at the caveat stage so
    the five-stage walk can attribute a failure to the right stage.
    """
    body = _text(text, TEXT_LIMIT)
    parts = body.split("|")
    if len(parts) < 4:
        raise ValueError(ERROR)

    if parts[0] != MARKER:
        raise ValueError(ERROR)

    location = _text(parts[1], LOCATION_LIMIT)
    if not LOCATION_PATTERN.fullmatch(location):
        raise ValueError(ERROR)

    identifier = _text(parts[2], ID_LIMIT)
    if not ID_PATTERN.fullmatch(identifier):
        raise ValueError(ERROR)

    signature = _text(parts[3], ID_LIMIT)
    if not SIG_PATTERN.fullmatch(signature):
        raise ValueError(ERROR)

    caveats = tuple(parts[4:])
    if len(caveats) > MAX_CAVEATS:
        raise ValueError(ERROR)
    for caveat in caveats:
        _text(caveat, CAVEAT_LIMIT)

    return {
        "location": location,
        "identifier": identifier,
        "signature": signature,
        "caveats": caveats,
    }


def attenuate(macaroon, caveat, key):
    """Return a narrowed macaroon with ``caveat`` appended.

    Attenuation is append-only: existing conditions keep their order and
    none can be removed.  The signature is recomputed over the whole fold,
    and the result may carry at most ``MAX_CAVEATS`` conditions.
    """
    caveat_predicate(caveat)
    caveats = tuple(macaroon["caveats"]) + (caveat,)
    if len(caveats) > MAX_CAVEATS:
        raise ValueError(ERROR)
    signature = compute_signature(macaroon["identifier"], caveats, key)
    return {
        "location": macaroon["location"],
        "identifier": macaroon["identifier"],
        "signature": signature,
        "caveats": caveats,
    }


def verify_root(macaroon, key):
    """Recompute the full folded signature and compare it byte-for-byte."""
    result = {"state": "rejected", "reason": ""}
    try:
        expected = compute_signature(
            macaroon["identifier"], macaroon["caveats"], key
        )
        provided = str(macaroon["signature"])
    except (TypeError, ValueError, KeyError):
        result["reason"] = "signature_mismatch"
        return result
    if not hmac.compare_digest(provided, expected):
        result["reason"] = "signature_mismatch"
        return result
    result["state"] = "ok"
    return result


def discharge(caveats, discharges, key):
    """Verify every third party caveat against the discharge store.

    Each named discharge must exist, parse as a macaroon with valid caveat
    grammar, carry the matching identifier, verify under the root key and
    contain no third party caveat of its own (no chained release).
    """
    result = {"state": "rejected", "reason": "", "names": ()}
    store = discharges if isinstance(discharges, dict) else {}
    names = []

    for caveat in caveats:
        predicate = caveat_predicate(caveat)
        if predicate["kind"] != "thirdparty":
            continue

        name = predicate["value"]
        token = store.get(name)
        if token is None:
            result["reason"] = "missing_discharge"
            return result

        try:
            parsed = parse_macaroon(token)
            discharge_predicates = [
                caveat_predicate(item) for item in parsed["caveats"]
            ]
        except (TypeError, ValueError):
            result["reason"] = "malformed_discharge"
            return result

        if parsed["identifier"] != name:
            result["reason"] = "wrong_discharge"
            return result

        verdict = verify_root(parsed, key)
        if verdict["state"] != "ok":
            result["reason"] = "discharge_signature"
            return result

        if any(item["kind"] == "thirdparty" for item in discharge_predicates):
            result["reason"] = "nested_discharge"
            return result

        names.append(name)

    result.update(state="ok", names=tuple(names))
    return result


def _context_moment(context):
    """Return the context ``now`` as a naive UTC datetime, or ``None``."""
    if not isinstance(context, dict):
        return None
    moment = context.get("now")
    if not isinstance(moment, datetime.datetime):
        return None
    if moment.tzinfo is not None:
        # The contract's time limit is Zulu (UTC); normalize an aware clock
        # to UTC wall time before comparing against the naive limit.
        moment = moment.astimezone(datetime.timezone.utc).replace(tzinfo=None)
    return moment


def satisfy_context(caveats, context):
    """Evaluate the account, time and resource caveats against context."""
    result = {"state": "rejected", "reason": ""}

    moment = _context_moment(context)
    if moment is None:
        result["reason"] = "malformed_context"
        return result

    for caveat in caveats:
        predicate = caveat_predicate(caveat)
        kind = predicate["kind"]

        if kind == "account":
            if context.get("account") != predicate["value"]:
                result["reason"] = "account_mismatch"
                return result

        elif kind == "time":
            # Strict upper bound: equality with the limit is already expired.
            if moment >= predicate["value"]:
                result["reason"] = "time_expired"
                return result

        elif kind == "resource":
            if context.get("resource") not in predicate["value"]:
                result["reason"] = "resource_denied"
                return result

        # thirdparty caveats are resolved at the discharge stage.

    result["state"] = "ok"
    return result


def _reject(result, stage, reason):
    """Mark ``result`` rejected at ``stage`` and clear identity/conditions.

    ``stages`` is the prefix of the pipeline up to and including the stage
    where the refusal happened; the identifier and caveats are always wiped
    so a rejected result never leaks the credential's identity.
    """
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["identifier"] = ""
    result["caveats"] = ()
    return result


def authorize(text, key, context, discharges=None):
    """Run the five-stage authorization pipeline over one credential."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "identifier": "",
        "caveats": (),
    }

    # Stage 1: parse the record and enforce its shape.
    try:
        macaroon = parse_macaroon(text)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_macaroon")

    # Stage 2: verify the full folded root signature.
    verdict = verify_root(macaroon, key)
    if verdict["state"] != "ok":
        return _reject(result, "root", verdict["reason"])

    # Stage 3: every caveat must be one of the four contracted predicates.
    try:
        for caveat in macaroon["caveats"]:
            caveat_predicate(caveat)
    except (TypeError, ValueError):
        return _reject(result, "caveat", "malformed_caveat")

    # Stage 4: resolve third party discharges.
    discharged = discharge(macaroon["caveats"], discharges or {}, key)
    if discharged["state"] != "ok":
        return _reject(result, "discharge", discharged["reason"])

    # Stage 5: evaluate the remaining predicates against the request context.
    satisfied = satisfy_context(macaroon["caveats"], context)
    if satisfied["state"] != "ok":
        return _reject(result, "context", satisfied["reason"])

    result.update(
        state="accepted",
        stage="context",
        reason="",
        stages=list(STAGES),
        identifier=macaroon["identifier"],
        caveats=macaroon["caveats"],
    )
    return result
