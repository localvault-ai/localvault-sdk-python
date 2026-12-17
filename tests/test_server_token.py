import base64
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fakes import serve

from localvault_sdk.server import Identity, Membership, TokenRejectedError, verify_access_token

ISS = "https://auth.example.test/realms/localvault"
AUD = "app"
USER = "11111111-1111-4111-8111-111111111111"
ORG = "22222222-2222-4222-8222-222222222222"
ORG2 = "33333333-3333-4333-8333-333333333333"
T1 = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
ORG_CLAIM = {"acme": {"id": ORG, "tenant_id": [T1], "displayName": ["Acme"]}}

SIGNER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
FOREIGN = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OPTS = {"issuer": ISS, "audience": AUD, "keys": lambda token: SIGNER.public_key()}


def mint(over=None, *, key=SIGNER, alg="RS256", exp=300, drop=(), nbf=None):
    claims = {
        "typ": "Bearer",
        "azp": "localvault-cli",
        "email": "a@example.test",
        "name": "A",
        "realm_access": {"roles": ["lv-admin"]},
        "organization": ORG_CLAIM,
        "iss": ISS,
        "aud": AUD,
        "sub": USER,
        "iat": int(time.time()),
        "exp": int(time.time()) + exp,
        **(over or {}),
    }
    if nbf is not None:
        claims["nbf"] = int(time.time()) + nbf
    for k in list(claims):
        if claims[k] is None or k in drop:
            del claims[k]
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": "k1"})


def rejected(token, **opts):
    with pytest.raises(TokenRejectedError) as e:
        verify_access_token(token, **{**OPTS, **opts})
    return e.value


def test_valid_token_identity():
    assert verify_access_token(mint(), **OPTS) == Identity(
        user_id=USER,
        org_id=ORG,
        memberships=[Membership("acme", ORG, "Acme")],
        email="a@example.test",
        name="A",
        roles=["lv-admin"],
        via="token",
        client_id="localvault-cli",
    )


def test_expired_rejected():
    assert rejected(mint(exp=-60)).reason == "expired"


def test_clock_tolerance():
    verify_access_token(mint(exp=-5), **OPTS, clock_tolerance_sec=30)
    assert rejected(mint(exp=-20)).reason == "expired"  # default tolerance is 5 s


def test_foreign_key_rejected():
    assert rejected(mint(key=FOREIGN)).reason == "signature"


def test_wrong_iss_and_aud():
    assert rejected(mint({"iss": "https://evil.example.test/realms/x"})).reason == "issuer"
    assert rejected(mint({"aud": "other-app"})).reason == "audience"


def test_prefix_or_substring_iss_rejected():
    # PyJWT 2.10.0 matched iss by substring (CVE-2024-53861)
    assert rejected(mint({"iss": "https://auth.example.test/realms/local"})).reason == "issuer"
    assert rejected(mint({"iss": ISS + "/evil"})).reason == "issuer"


def test_zero_orgs():
    assert rejected(mint({"organization": {}})).reason == "organization"
    assert rejected(mint(drop=("organization",))).reason == "organization"


def test_two_orgs():
    assert rejected(mint({"organization": {**ORG_CLAIM, "beta": {"id": ORG2, "tenant_id": [T1]}}})).reason == "organization"


def test_org_without_tenant_id_is_dropped_leaving_zero():
    assert rejected(mint({"organization": {"acme": {"id": ORG}}})).reason == "organization"


def test_untenanted_org_next_to_valid_one_is_ignored():
    got = verify_access_token(mint({"organization": {**ORG_CLAIM, "beta": {"id": ORG2}}}), **OPTS)
    assert got.org_id == ORG


def test_alg_none_rejected():
    def b64(o):
        return base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()

    body = {"iss": ISS, "aud": AUD, "sub": USER, "exp": int(time.time()) + 300, "typ": "Bearer", "organization": ORG_CLAIM}
    rejected(f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(body)}.")


def test_hs256_rejected():
    t = jwt.encode(
        {"iss": ISS, "aud": AUD, "sub": USER, "exp": int(time.time()) + 300, "typ": "Bearer", "organization": ORG_CLAIM},
        "0123456789abcdef0123456789abcdef",
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    rejected(t)


def test_hs256_signed_with_the_public_key_as_secret_rejected():
    # classic key-confusion attack: the verifier must not take the RSA public key as an HMAC secret
    from cryptography.hazmat.primitives import serialization

    pem = SIGNER.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    claims = {"iss": ISS, "aud": AUD, "sub": USER, "exp": int(time.time()) + 300, "typ": "Bearer", "organization": ORG_CLAIM}
    t = _hs_with(pem, claims)
    assert rejected(t).reason == "signature"


def _hs_with(secret: bytes, claims):
    import hashlib
    import hmac

    def b64(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    head = b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "k1"}).encode())
    signing = f"{head}.{b64(json.dumps(claims).encode())}"
    return signing + "." + b64(hmac.new(secret, signing.encode(), hashlib.sha256).digest())


def test_rs512_outside_allow_list_rejected():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    t = mint(key=k, alg="RS512")
    assert rejected(t, keys=lambda token: k.public_key()).reason == "signature"


def test_es256_accepted():
    k = ec.generate_private_key(ec.SECP256R1())
    got = verify_access_token(mint(key=k, alg="ES256"), issuer=ISS, audience=AUD, keys=lambda token: k.public_key())
    assert got.org_id == ORG


def test_missing_exp_and_sub_rejected():
    assert rejected(mint(drop=("exp",))).reason == "expired"
    rejected(mint(drop=("sub",)))


def test_nbf_in_future_has_own_reason():
    assert rejected(mint(nbf=600)).reason == "not_yet_valid"


def test_typ_other_than_bearer_rejected():
    for typ in ("Refresh", "ID", None):
        assert rejected(mint({"typ": typ})).reason == "type"


def test_garbage_rejected():
    rejected("not-a-jwt")
    rejected("")


def test_key_resolver_failure_is_a_rejection():
    def boom(token):
        raise RuntimeError("no key")

    rejected(mint(), keys=boom)


def test_message_is_generic_reason_and_cause_kept():
    a = rejected(mint({"aud": "other-app"}))
    b = rejected(mint(exp=-60))
    assert str(a) == str(b)
    for w in ("aud", "exp", "signature", "claim"):
        assert w not in str(a).lower()
    assert a.reason != b.reason
    assert a.__cause__ is not None


def test_needs_keys_or_jwks_url():
    with pytest.raises(ValueError):
        verify_access_token(mint(), issuer=ISS, audience=AUD)


def test_jwks_url_fetched_and_cached():
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(SIGNER.public_key()))
    jwk.update(kid="k1", alg="RS256", use="sig")
    srv, base, hits = serve(lambda *a: (200, {"keys": [jwk]}))
    try:
        url = base + "/certs"
        for _ in range(2):
            assert verify_access_token(mint(), issuer=ISS, audience=AUD, jwks_url=url).org_id == ORG
        assert len(hits) == 1
        # a key the JWKS does not hold is rejected
        assert rejected(mint(key=FOREIGN), keys=None, jwks_url=url).reason == "signature"
    finally:
        srv.shutdown()


def test_jwks_endpoint_down_is_a_rejection():
    rejected(mint(), keys=None, jwks_url="http://127.0.0.1:1/certs")
