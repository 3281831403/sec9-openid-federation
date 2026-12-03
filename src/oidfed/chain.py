"""OpenID Federation entity statement chains.

A chain document names a trust anchor and a list of compact entity statements.
Each statement is header.claims.signature, where both JSON parts and the
signature are base64url without padding and the signature is HMAC-SHA256 over
the first two segments.  Review walks parse, canonical, chain, signature,
policy and settle; a refused chain reports neither statements nor a digest.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json

ERROR = "invalid entity statement chain"
STAGES = ["parse", "canonical", "chain", "signature", "policy", "settle"]
ALGORITHM = "HS256"
SKEW_S = 60
MAX_STATEMENTS = 256
MAX_TOKEN = 4096

PROFILES = {
    "strict": {"max_depth": 4, "max_lifetime_s": 86400},
    "bridge": {"max_depth": 8, "max_lifetime_s": 604800},
    "audit": {"max_depth": 32, "max_lifetime_s": 2592000},
}
DEFAULT_PROFILE = "strict"


def signature_limits(profile=DEFAULT_PROFILE):
    """Return the caps that a chain reviewed under this profile must obey."""
    if profile not in PROFILES:
        raise ValueError(ERROR)
    entry = PROFILES[profile]
    return {
        "profile": profile,
        "max_depth": entry["max_depth"],
        "max_lifetime_s": entry["max_lifetime_s"],
        "algorithm": ALGORITHM,
    }


def _b64_decode(text):
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc


def _b64_text(value):
    text = str(value)
    if not text or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for ch in text):
        raise ValueError(ERROR)
    return text


def decode_statement(token):
    """Decode one compact statement without verifying its signature."""
    text = str(token)
    if not 1 <= len(text) <= MAX_TOKEN:
        raise ValueError(ERROR)
    parts = text.split(".")
    if len(parts) != 3:
        raise ValueError(ERROR)
    header_text, claims_text, signature_text = (
        _b64_text(part) for part in (parts[0], parts[1], parts[2])
    )
    try:
        header = json.loads(_b64_decode(header_text))
        claims = json.loads(_b64_decode(claims_text))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(ERROR) from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError(ERROR)
    algorithm = header.get("alg")
    kid = header.get("kid")
    issuer = claims.get("iss")
    subject = claims.get("sub")
    issued = claims.get("iat")
    expires = claims.get("exp")
    if not isinstance(algorithm, str) or not isinstance(kid, str):
        raise ValueError(ERROR)
    if algorithm != ALGORITHM:
        raise ValueError(ERROR)
    if not isinstance(issuer, str) or not isinstance(subject, str):
        raise ValueError(ERROR)
    if not issuer.startswith("https://") or not subject.startswith("https://"):
        raise ValueError(ERROR)
    for value in (issued, expires):
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(ERROR)
    return {
        "iss": issuer,
        "sub": subject,
        "iat": issued,
        "exp": expires,
        "kid": kid,
        "alg": algorithm,
        "signing_input": header_text + "." + claims_text,
        "signature": signature_text,
    }


def parse_chain(document):
    """Read the chain document without ordering its statements."""
    if isinstance(document, (bytes, bytearray)):
        try:
            text = bytes(document).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(ERROR) from exc
    else:
        text = str(document)
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(ERROR) from exc
    if not isinstance(raw, dict) or set(raw) != {"anchor", "statements"}:
        raise ValueError(ERROR)
    anchor = raw["anchor"]
    if not isinstance(anchor, str) or not anchor.startswith("https://"):
        raise ValueError(ERROR)
    tokens = raw["statements"]
    if not isinstance(tokens, list) or not 1 <= len(tokens) <= MAX_STATEMENTS:
        raise ValueError(ERROR)
    statements = []
    for token in tokens:
        if not isinstance(token, str):
            raise ValueError(ERROR)
        statements.append(decode_statement(token))
    return {"anchor": anchor, "statements": statements}


def statement_digest(statement):
    """A stable fingerprint of one decoded statement."""
    payload = json.dumps(
        {
            "iss": str(statement["iss"]),
            "sub": str(statement["sub"]),
            "iat": int(statement["iat"]),
            "exp": int(statement["exp"]),
            "kid": str(statement["kid"]),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def canonical_chain(record):
    """Order statements by issuer and subject, and fold repeats."""
    statements = sorted(
        record["statements"], key=lambda item: (item["iss"], item["sub"])
    )
    folded = []
    for statement in statements:
        if (
            folded
            and folded[-1]["iss"] == statement["iss"]
            and folded[-1]["sub"] == statement["sub"]
        ):
            previous = folded[-1]
            if (
                previous["iat"] == statement["iat"]
                and previous["exp"] == statement["exp"]
                and previous["kid"] == statement["kid"]
            ):
                continue
            raise ValueError(ERROR)
        folded.append(statement)
    return {"anchor": record["anchor"], "statements": folded}


def check_statement(statement, key):
    """Verify the HMAC signature of one statement."""
    if statement["alg"] != ALGORITHM:
        raise ValueError(ERROR)
    if isinstance(key, str):
        key = key.encode("utf-8")
    expected = base64.urlsafe_b64encode(
        hmac.new(key, statement["signing_input"].encode("ascii"), hashlib.sha256).digest()
    ).decode("ascii").rstrip("=")
    if not hmac.compare_digest(expected, statement["signature"]):
        raise ValueError(ERROR)
    return {"iss": statement["iss"], "sub": statement["sub"], "exp": statement["exp"]}


def resolve_statement(record, subject):
    """Look up a statement by its exact subject."""
    wanted = str(subject)
    for statement in record["statements"]:
        if statement["sub"] == wanted:
            return statement
    raise KeyError(wanted)


def _walk(record):
    statements = record["statements"]
    by_issuer = {}
    for statement in statements:
        by_issuer.setdefault(statement["iss"], []).append(statement)
    current = record["anchor"]
    seen = set()
    visited = 0
    while visited < len(statements):
        if current in seen:
            raise ValueError(ERROR)
        seen.add(current)
        hop = by_issuer.get(current, [])
        if len(hop) != 1:
            raise ValueError(ERROR)
        current = hop[0]["sub"]
        visited += 1
    if current in seen:
        raise ValueError(ERROR)
    return visited


def assess_chain(document, key, now_s, profile=DEFAULT_PROFILE):
    """Run the six stage review and report the first refusing stage."""
    caps = signature_limits(profile)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "statements": None,
        "digest": None,
    }
    attempted = ["parse"]
    try:
        record = parse_chain(document)
    except ValueError:
        result.update(reason="malformed_chain", stages=list(attempted))
        return result
    result["stage"] = "canonical"
    attempted.append("canonical")
    try:
        record = canonical_chain(record)
    except ValueError:
        result.update(reason="noncanonical_chain", stages=list(attempted))
        return result
    result["stage"] = "chain"
    attempted.append("chain")
    try:
        _walk(record)
    except ValueError:
        result.update(reason="broken_chain", stages=list(attempted))
        return result
    result["stage"] = "signature"
    attempted.append("signature")
    for item in record["statements"]:
        try:
            check_statement(item, key)
        except ValueError:
            result.update(reason="bad_statement", stages=list(attempted))
            return result
    result["stage"] = "policy"
    attempted.append("policy")
    if len(record["statements"]) > caps["max_depth"]:
        result.update(reason="too_many_statements", stages=list(attempted))
        return result
    for item in record["statements"]:
        if item["iat"] > int(now_s) + SKEW_S:
            result.update(reason="future_statement", stages=list(attempted))
            return result
        if int(now_s) >= item["exp"]:
            result.update(reason="expired_statement", stages=list(attempted))
            return result
        if item["exp"] - item["iat"] > caps["max_lifetime_s"]:
            result.update(reason="long_lived_statement", stages=list(attempted))
            return result
    result["stage"] = "settle"
    attempted.append("settle")
    digest = hashlib.sha256(
        "\n".join(statement_digest(item) for item in record["statements"]).encode("utf-8")
    ).hexdigest()
    result.update(
        state="trusted",
        reason="",
        stages=list(attempted),
        statements=record["statements"],
        digest=digest,
        profile=profile,
    )
    return result