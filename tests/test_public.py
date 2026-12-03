"""Public smoke tests for OpenID Federation statement chains."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from oidfed import (
    assess_chain,
    canonical_chain,
    check_statement,
    decode_statement,
    parse_chain,
    resolve_statement,
    signature_limits,
    statement_digest,
)

ANCHOR = "https://anchor.example"
INTER = "https://inter.example"
RP = "https://rp.example"
KEY = b"federation-hmac-key-000000000000"
WRONG = b"federation-hmac-key-ffffffffffff"
NOW = 1_800_000_000


def b64(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def token(iss, sub, iat=None, exp=None, key=KEY, alg="HS256", kid="anchor-key"):
    issued = NOW - 60 if iat is None else iat
    expires = NOW + 3600 if exp is None else exp
    header = {"alg": alg, "kid": kid, "typ": "entity-statement"}
    claims = {"iss": iss, "sub": sub, "iat": issued, "exp": expires}
    head = b64(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    body = b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    signature = b64(hmac.new(key, (head + "." + body).encode("ascii"), hashlib.sha256).digest())
    return head + "." + body + "." + signature


def chain(*tokens, anchor=ANCHOR):
    return json.dumps({"anchor": anchor, "statements": list(tokens)})


def test_limits_follow_the_profile() -> None:
    strict = signature_limits()
    assert strict["profile"] == "strict"
    assert (strict["max_depth"], strict["max_lifetime_s"]) == (4, 86400)
    assert signature_limits("bridge")["max_depth"] == 8
    assert signature_limits("audit")["max_lifetime_s"] == 2592000
    assert strict["algorithm"] == "HS256"
    for bad in ("Strict", "", "leaf"):
        with pytest.raises(ValueError):
            signature_limits(bad)


def test_chain_is_ordered_and_the_digest_sees_expiry() -> None:
    first = token(ANCHOR, INTER)
    second = token(INTER, RP)
    loaded = assess_chain(chain(second, first), KEY, NOW)
    assert loaded["state"] == "trusted"
    assert loaded["stage"] == "settle"
    assert loaded["stages"] == ["parse", "canonical", "chain", "signature", "policy", "settle"]
    assert [item["iss"] for item in loaded["statements"]] == [ANCHOR, INTER]
    assert len(loaded["digest"]) == 64
    assert assess_chain(chain(first, second), KEY, NOW)["digest"] == loaded["digest"]
    early = canonical_chain(parse_chain(chain(token(ANCHOR, INTER, exp=NOW + 10))))["statements"][0]
    late = canonical_chain(parse_chain(chain(token(ANCHOR, INTER, exp=NOW + 20))))["statements"][0]
    assert statement_digest(early) != statement_digest(late)
    decoded = decode_statement(first)
    assert decoded["iss"] == ANCHOR
    assert decoded["sub"] == INTER


def test_duplicate_statements_fold_and_expiry_conflicts_are_refused() -> None:
    same = token(ANCHOR, INTER)
    folded = assess_chain(chain(same, same), KEY, NOW)
    assert folded["state"] == "trusted"
    assert len(folded["statements"]) == 1
    conflict = chain(token(ANCHOR, INTER, exp=NOW + 100), token(ANCHOR, INTER, exp=NOW + 200))
    refused = assess_chain(conflict, KEY, NOW)
    assert refused["state"] == "rejected"
    assert refused["stage"] == "canonical"
    assert refused["reason"] == "noncanonical_chain"
    assert refused["stages"] == ["parse", "canonical"]
    assert refused["statements"] is None
    assert refused["digest"] is None
    with pytest.raises(ValueError):
        canonical_chain(parse_chain(conflict))


def test_chain_signature_expiry_and_depth() -> None:
    broken = chain(token(ANCHOR, INTER), token("https://other.example", RP))
    refused = assess_chain(broken, KEY, NOW)
    assert refused["stage"] == "chain"
    assert refused["reason"] == "broken_chain"
    assert refused["stages"] == ["parse", "canonical", "chain"]
    forged = chain(token(ANCHOR, RP, key=WRONG))
    assert assess_chain(forged, KEY, NOW)["reason"] == "bad_statement"
    expired = chain(token(ANCHOR, RP, exp=NOW))
    assert assess_chain(expired, KEY, NOW)["reason"] == "expired_statement"
    four = chain(
        token(ANCHOR, "https://a.example"),
        token("https://a.example", "https://b.example"),
        token("https://b.example", "https://c.example"),
        token("https://c.example", RP),
    )
    assert assess_chain(four, KEY, NOW)["state"] == "trusted"
    with pytest.raises(ValueError):
        check_statement(canonical_chain(parse_chain(forged))["statements"][0], KEY)


def test_statement_shape_and_lookup_are_exact() -> None:
    good = token(ANCHOR, RP)
    with pytest.raises(ValueError):
        parse_chain(chain(good + ".extra"))
    with pytest.raises(ValueError):
        parse_chain(chain(good.split(".")[0] + "." + good.split(".")[1]))
    record = canonical_chain(parse_chain(chain(token(ANCHOR, INTER), token(INTER, RP))))
    assert resolve_statement(record, RP)["sub"] == RP
    assert resolve_statement(record, INTER)["sub"] == INTER
    for shorter in ("https://rp.exampl", "https://inter"):
        with pytest.raises(KeyError):
            resolve_statement(record, shorter)