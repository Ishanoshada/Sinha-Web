"""Functional and web-security tests for the Sinha Flask web application."""

import io
import json
from pathlib import Path
import re
import sys

import pytest

WEB_ROOT = Path(__file__).resolve().parent.parent
if str(WEB_ROOT) not in sys.path:
    sys.path.insert(0, str(WEB_ROOT))

from app import create_app
from security import RateLimiter
from sinha import ALPHABET
from sinha.encoding import _from_letters, _to_letters
from sinha.rsa.keys import SEAL_TAG


@pytest.fixture()
def client():
    app = create_app({"TESTING": True, "RATE_LIMIT_ENABLED": False})
    with app.test_client() as test_client:
        yield test_client


def _csrf(client):
    res = client.get("/api/csrf-token")
    assert res.status_code == 200
    return res.get_json()["csrf_token"]


def _post_json(client, path, payload, token):
    return client.post(
        path,
        json=payload,
        headers={"X-CSRF-Token": token},
    )


def test_security_headers_and_csp(client):
    res = client.get("/")
    assert res.status_code == 200
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["X-Frame-Options"] == "DENY"
    assert res.headers["Referrer-Policy"] == "no-referrer"
    assert res.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert res.headers["Cross-Origin-Embedder-Policy"] == "require-corp"
    assert res.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert res.headers["X-DNS-Prefetch-Control"] == "off"
    assert res.headers["X-Download-Options"] == "noopen"
    assert "default-src 'self'" in res.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in res.headers["Content-Security-Policy"]
    assert "no-store" in res.headers["Cache-Control"]
    assert "Strict-Transport-Security" not in res.headers

    set_cookie = res.headers.get("Set-Cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Strict" in set_cookie
    html = res.get_data(as_text=True)
    assert re.search(r'<meta name="csrf-token" content="[^"]+">', html)
    assert '<meta name="referrer" content="no-referrer">' in html
    assert 'id="btn-file-enc-genkey"' in html
    assert 'id="btn-file-dec-genkey"' in html
    assert 'id="hash-verify-form"' in html
    assert 'id="btn-send-to-hash-verify"' in html
    assert 'id="btn-wipe-secrets"' in html
    assert 'href="https://github.com/ishanoshada"' in html
    assert 'href="https://github.com/ishanoshada/Sinha"' in html
    assert 'rel="noopener noreferrer"' in html
    assert 'data-tab="rsa"' in html
    assert 'data-tab="jwt"' in html
    assert 'data-tab="docs-cipher"' in html
    assert 'data-tab="docs-math"' in html
    assert 'data-tab="packages"' in html
    assert 'id="tab-packages"' in html
    assert 'https://pypi.org/project/Sinha/' in html
    assert 'https://www.npmjs.com/package/@ishanoshada/sinha' in html
    assert 'https://pkg.go.dev/github.com/Ishanoshada/Sinha-GoLang' in html
    assert 'https://crates.io/crates/sinha' in html
    assert 'id="btn-open-api-docs"' in html
    assert 'id="api-docs-modal"' in html
    assert 'id="tab-rsa"' in html
    assert 'id="tab-jwt"' in html
    assert 'id="tab-docs-cipher"' in html
    assert 'id="tab-docs-math"' in html
    assert 'https://sinha.ishanoshada.com' in html
    assert 'href="mailto:ishan.kodithuwakku.official@gmail.com"' in html
    assert "\u2014" not in html


def test_hsts_when_enabled():
    app = create_app({"TESTING": True, "HSTS_ENABLED": True})
    with app.test_client() as c:
        res = c.get("/health")
        assert res.headers["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains"


def test_csrf_enforced_on_post(client):
    no_tok = client.post("/api/keygen", json={})
    assert no_tok.status_code == 403

    _csrf(client)
    bad_tok = client.post("/api/keygen", json={}, headers={"X-CSRF-Token": "wrong-token"})
    assert bad_tok.status_code == 403

    tok = _csrf(client)
    ok = _post_json(client, "/api/keygen", {}, tok)
    assert ok.status_code == 200


def test_origin_host_media_type_and_nul_byte_defenses():
    app = create_app({
        "TESTING": True,
        "RATE_LIMIT_ENABLED": False,
        "TRUSTED_HOSTS": ("localhost", "127.0.0.1"),
    })
    with app.test_client() as c:
        tok = _csrf(c)

        # Cross-origin Origin header rejected even with valid CSRF token
        cross = c.post(
            "/api/keygen",
            json={},
            headers={"X-CSRF-Token": tok, "Origin": "https://evil.example"},
        )
        assert cross.status_code == 403

        # Sec-Fetch-Site: cross-site rejected
        sfs = c.post(
            "/api/keygen",
            json={},
            headers={"X-CSRF-Token": tok, "Sec-Fetch-Site": "cross-site"},
        )
        assert sfs.status_code == 403

        # Null origin rejected
        null_orig = c.post(
            "/api/keygen",
            json={},
            headers={"X-CSRF-Token": tok, "Origin": "null"},
        )
        assert null_orig.status_code == 403

        # Untrusted Host header rejected
        bad_host = c.get("/health", headers={"Host": "evil.example"})
        assert bad_host.status_code == 400

        # Non-JSON content-type rejected with 415
        bad_ct = c.post(
            "/api/hash",
            data="text=hello",
            content_type="text/plain",
            headers={"X-CSRF-Token": tok},
        )
        assert bad_ct.status_code == 415

        # NUL byte rejected in key/hash fields
        nul_hash = _post_json(c, "/api/hash", {"text": "abc\x00def"}, tok)
        assert nul_hash.status_code == 400


def test_rate_limiter_bounds_memory():
    rl = RateLimiter(window_seconds=60, max_keys=3)
    for i in range(10):
        rl.allow(f"10.0.0.{i}", 5)
    assert len(rl._buckets) <= 3


def test_vercel_config_and_entrypoint():
    cfg = json.loads((WEB_ROOT / "vercel.json").read_text(encoding="utf-8"))
    assert cfg["functions"]["app.py"]["maxDuration"] == 30

    from app import app as root_app
    with root_app.test_client() as c:
        res = c.get("/health")
        assert res.status_code == 200
        assert res.get_json()["status"] == "ok"


def test_rate_limiter_blocks_excess_requests():
    app = create_app({
        "TESTING": True,
        "RATE_LIMIT_ENABLED": True,
        "RATE_LIMIT_DEFAULT": 3,
        "RATE_LIMIT_HEAVY": 2,
    })
    with app.test_client() as c:
        tok = _csrf(c)  # 1st /api/ request
        assert _post_json(c, "/api/keygen", {}, tok).status_code == 200  # 2nd
        assert _post_json(c, "/api/keygen", {}, tok).status_code == 200  # 3rd
        blocked = _post_json(c, "/api/keygen", {}, tok)  # 4th -> 429
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers


def test_payload_size_limit_and_input_validation():
    app = create_app({
        "TESTING": True,
        "RATE_LIMIT_ENABLED": False,
        "MAX_CONTENT_LENGTH": 256,
    })
    with app.test_client() as c:
        tok = _csrf(c)
        too_big = c.post(
            "/api/hash",
            data=b'{"text": "' + b"a" * 512 + b'"}',
            content_type="application/json",
            headers={"X-CSRF-Token": tok},
        )
        assert too_big.status_code == 413

        bad_type = _post_json(c, "/api/keygen", {"group": True}, tok)
        assert bad_type.status_code == 400

        bad_json = c.post(
            "/api/hash",
            data=b"{not-json",
            content_type="application/json",
            headers={"X-CSRF-Token": tok},
        )
        assert bad_json.status_code == 400


def test_kdf_dos_bounds_enforced(client):
    tok = _csrf(client)
    pp = _post_json(client, "/api/passphrase", {"bits": 128}, tok).get_json()["passphrase"]
    res = _post_json(
        client,
        "/api/encrypt",
        {
            "mode": "password",
            "password": pp,
            "plaintext": "hello",
            "logn": 20,
            "passes": 1,
            "unsafe_low_cost": False,
        },
        tok,
    )
    assert res.status_code == 400
    assert "between 8 and 14" in res.get_json()["error"]


def test_encrypt_decrypt_key_password_dual_and_tamper(client):
    tok = _csrf(client)
    key = _post_json(client, "/api/keygen", {"group": 11}, tok).get_json()["key"]
    assert len(key.replace(" ", "")) == 44

    # Key mode roundtrip
    enc = _post_json(
        client,
        "/api/encrypt",
        {"mode": "key", "key": key, "plaintext": "ආයුබෝවන්, Hello!"},
        tok,
    )
    assert enc.status_code == 200
    ct = enc.get_json()["ciphertext"]

    dec = _post_json(
        client,
        "/api/decrypt",
        {"mode": "key", "key": key, "ciphertext": ct},
        tok,
    )
    assert dec.status_code == 200
    assert dec.get_json()["plaintext"] == "ආයුබෝවන්, Hello!"

    # Tamper detection
    tampered = ct[:-1] + ALPHABET[(ALPHABET.index(ct[-1]) + 1) % 64]
    bad_dec = _post_json(
        client,
        "/api/decrypt",
        {"mode": "key", "key": key, "ciphertext": tampered},
        tok,
    )
    assert bad_dec.status_code == 400

    # Weak password rejection
    weak = _post_json(
        client,
        "/api/encrypt",
        {"mode": "password", "password": "password123", "plaintext": "hi", "logn": 8},
        tok,
    )
    assert weak.status_code == 400

    # Dual mode with strong passphrase
    pp = _post_json(client, "/api/passphrase", {"bits": 128}, tok).get_json()["passphrase"]
    dual_enc = _post_json(
        client,
        "/api/encrypt",
        {
            "mode": "dual",
            "key": key,
            "password": pp,
            "plaintext": "dual secret",
            "logn": 8,
            "passes": 1,
            "unsafe_low_cost": True,
        },
        tok,
    )
    assert dual_enc.status_code == 200
    dual_ct = dual_enc.get_json()["ciphertext"]
    dual_dec = _post_json(
        client,
        "/api/decrypt",
        {
            "mode": "dual",
            "key": key,
            "password": pp,
            "ciphertext": dual_ct,
            "logn": 8,
            "passes": 1,
            "unsafe_low_cost": True,
        },
        tok,
    )
    assert dual_dec.status_code == 200
    assert dual_dec.get_json()["plaintext"] == "dual secret"


def test_file_encrypt_decrypt_roundtrip_and_filename_sanitization(client):
    tok = _csrf(client)
    key = _post_json(client, "/api/keygen", {}, tok).get_json()["key"]
    payload = b"\x00\x01\x02binary-secret-\xff"

    enc_res = client.post(
        "/api/encrypt-file",
        data={
            "file": (io.BytesIO(payload), "../../evil/secret.bin"),
            "mode": "key",
            "key": key,
        },
        headers={"X-CSRF-Token": tok},
        content_type="multipart/form-data",
    )
    assert enc_res.status_code == 200
    assert ".." not in enc_res.headers.get("Content-Disposition", "")
    encrypted_bytes = enc_res.data

    dec_res = client.post(
        "/api/decrypt-file",
        data={
            "file": (io.BytesIO(encrypted_bytes), "secret.bin.sinha.txt"),
            "mode": "key",
            "key": key,
        },
        headers={"X-CSRF-Token": tok},
        content_type="multipart/form-data",
    )
    assert dec_res.status_code == 200
    assert dec_res.headers["Content-Security-Policy"] == "sandbox; default-src 'none'"
    assert dec_res.data == payload


def test_hash_mac_roll_check_and_password_endpoints(client):
    tok = _csrf(client)

    h = _post_json(client, "/api/hash", {"text": "ශ්‍රී ලංකා", "group": 8}, tok)
    assert h.status_code == 200
    digest_grouped = h.get_json()["hash"]
    assert len(h.get_json()["fingerprint"]) == 8

    hv_ok = _post_json(
        client,
        "/api/hash-verify",
        {"text": "ශ්‍රී ලංකා", "hash": digest_grouped},
        tok,
    )
    assert hv_ok.status_code == 200
    assert hv_ok.get_json()["valid"] is True

    hv_ungrouped = _post_json(
        client,
        "/api/hash-verify",
        {"text": "ශ්‍රී ලංකා", "hash": digest_grouped.replace(" ", "")},
        tok,
    )
    assert hv_ungrouped.status_code == 200
    assert hv_ungrouped.get_json()["valid"] is True

    hv_bad = _post_json(
        client,
        "/api/hash-verify",
        {"text": "tampered", "hash": digest_grouped},
        tok,
    )
    assert hv_bad.status_code == 200
    assert hv_bad.get_json()["valid"] is False

    hv_empty = _post_json(
        client,
        "/api/hash-verify",
        {"text": "abc", "hash": "   "},
        tok,
    )
    assert hv_empty.status_code == 400

    hf = client.post(
        "/api/hash-file",
        data={"file": (io.BytesIO(b"hello file"), "demo.txt")},
        headers={"X-CSRF-Token": tok},
        content_type="multipart/form-data",
    )
    assert hf.status_code == 200
    assert hf.get_json()["size"] == 10

    mac_res = _post_json(client, "/api/mac", {"key": "k1", "text": "hello"}, tok)
    assert mac_res.status_code == 200
    tag = mac_res.get_json()["mac"]

    v_ok = _post_json(client, "/api/mac-verify", {"key": "k1", "text": "hello", "tag": tag}, tok)
    assert v_ok.get_json()["valid"] is True
    v_bad = _post_json(client, "/api/mac-verify", {"key": "k2", "text": "hello", "tag": tag}, tok)
    assert v_bad.get_json()["valid"] is False

    rh = _post_json(client, "/api/roll/hash", {"seed": "demo", "text": "key-1", "buckets": 1024}, tok)
    assert rh.status_code == 200
    assert 0 <= rh.get_json()["bucket"] < 1024

    rf = _post_json(
        client,
        "/api/roll/find",
        {"seed": "demo", "text": "ශ්‍රී ලංකාව ශ්‍රී ලංකා", "pattern": "ශ්‍රී ලංකා"},
        tok,
    )
    assert rf.get_json()["positions"] == [0, 12]

    enc_chk = _post_json(client, "/api/check/encode", {"text": "කඛගඝඞඅආ"}, tok)
    coded = enc_chk.get_json()["encoded"]
    assert _post_json(client, "/api/check/verify", {"text": coded}, tok).get_json()["valid"] is True

    typo = coded[:2] + ("අ" if coded[2] != "අ" else "ආ") + coded[3:]
    fixed = _post_json(client, "/api/check/correct", {"text": typo}, tok).get_json()
    assert fixed["corrected"] == coded
    assert fixed["status"] == "corrected@2"

    pw_chk = _post_json(client, "/api/password/check", {"password": "password123"}, tok).get_json()
    assert pw_chk["meets_minimum"] is False

    info = client.get("/api/info")
    assert info.status_code == 200
    assert info.get_json()["base_url"] == "https://sinha.ishanoshada.com"
    assert info.get_json()["alphabet_size"] == 64

    docs = client.get("/api/docs")
    assert docs.status_code == 200
    assert any(ep["path"] == "/api/kdf/derive" for ep in docs.get_json()["endpoints"])

    fp = _post_json(client, "/api/fingerprint", {"text": "ishan", "letters": 8}, tok)
    assert fp.status_code == 200
    assert len(fp.get_json()["fingerprint"]) == 8

    rb = _post_json(client, "/api/roll/bucket", {"seed": "demo", "text": "key-1", "buckets": 256}, tok)
    assert rb.status_code == 200
    assert 0 <= rb.get_json()["bucket"] < 256

    cl = _post_json(client, "/api/check/letters", {"text": "කඛගඝඞඅආ"}, tok)
    assert cl.status_code == 200
    assert len(cl.get_json()["check"]) == 2

    ct = _post_json(client, "/api/password/crack-time", {"bits": 128, "guesses_per_sec": 1e10}, tok)
    assert ct.status_code == 200
    assert "years" in ct.get_json()["crack_time"]

    kd = _post_json(client, "/api/kdf/derive", {"password": "pw", "salt": "salt", "logn": 8, "passes": 1}, tok)
    assert kd.status_code == 200
    assert len(kd.get_json()["key_hex"]) == 64
    assert len(kd.get_json()["key_letters"]) == 44

    kd_dos = _post_json(client, "/api/kdf/derive", {"password": "pw", "salt": "salt", "logn": 20, "passes": 1}, tok)
    assert kd_dos.status_code == 400

    xres = _post_json(client, "/api/xof", {"data": "hello", "outlen": 32, "domain": 8}, tok)
    assert xres.status_code == 200
    assert len(xres.get_json()["hex"]) == 64


def test_rsa_endpoints_and_security_bounds(client):
    tok = _csrf(client)

    # Reject < 2048 bits without unsafe_small and reject > max_rsa_bits
    small_denied = _post_json(client, "/api/rsa/keygen", {"bits": 1024}, tok)
    assert small_denied.status_code == 400
    too_big = _post_json(client, "/api/rsa/keygen", {"bits": 4096}, tok)
    assert too_big.status_code == 400

    # Generate 1024-bit test keypair with scrypt sealing (fast for test)
    pp = _post_json(client, "/api/passphrase", {"bits": 128}, tok).get_json()["passphrase"]
    kg = _post_json(
        client,
        "/api/rsa/keygen",
        {"bits": 1024, "unsafe_small": True, "password": pp, "scrypt_logn": 15},
        tok,
    )
    assert kg.status_code == 200
    kg_data = kg.get_json()
    assert kg_data["sealed"] is True
    assert kg_data["kdf"] == "auto"
    pub = kg_data["public_key"]
    priv = kg_data["private_key"]

    # Fingerprint endpoint
    fp = _post_json(client, "/api/rsa/fingerprint", {"public_key": pub}, tok)
    assert fp.status_code == 200
    assert fp.get_json()["fingerprint"] == kg_data["fingerprint"]

    # Hybrid encrypt & decrypt
    enc = _post_json(client, "/api/rsa/encrypt", {"public_key": pub, "plaintext": "ආයුබෝවන් RSA"}, tok)
    assert enc.status_code == 200
    ct = enc.get_json()["ciphertext"]

    dec = _post_json(
        client,
        "/api/rsa/decrypt",
        {"private_key": priv, "ciphertext": ct, "password": pp},
        tok,
    )
    assert dec.status_code == 200
    assert dec.get_json()["plaintext"] == "ආයුබෝවන් RSA"

    # Wrong password rejected
    bad_pw = _post_json(
        client,
        "/api/rsa/decrypt",
        {"private_key": priv, "ciphertext": ct, "password": "wrong-password"},
        tok,
    )
    assert bad_pw.status_code == 400

    # Tampered ciphertext rejected with uniform SinhaRSAError (400)
    tampered = ct[:-1] + ALPHABET[(ALPHABET.index(ct[-1]) + 1) % 64]
    bad_ct = _post_json(
        client,
        "/api/rsa/decrypt",
        {"private_key": priv, "ciphertext": tampered, "password": pp},
        tok,
    )
    assert bad_ct.status_code == 400

    # Hostile SKS1 scrypt log_n=22 header rejected before allocation
    raw_priv = bytearray(_from_letters(priv))
    assert raw_priv[:4] == SEAL_TAG
    raw_priv[4] = 22
    hostile_priv = _to_letters(bytes(raw_priv))
    hostile_res = _post_json(
        client,
        "/api/rsa/decrypt",
        {"private_key": hostile_priv, "ciphertext": ct, "password": pp},
        tok,
    )
    assert hostile_res.status_code == 400
    assert "exceeds server limit" in hostile_res.get_json()["error"]

    # RSA-PSS sign & verify
    sig_res = _post_json(
        client,
        "/api/rsa/sign",
        {"private_key": priv, "message": "pay 100 LKR", "password": pp},
        tok,
    )
    assert sig_res.status_code == 200
    sig = sig_res.get_json()["signature"]

    v_ok = _post_json(
        client,
        "/api/rsa/verify",
        {"public_key": pub, "message": "pay 100 LKR", "signature": sig},
        tok,
    )
    assert v_ok.status_code == 200 and v_ok.get_json()["valid"] is True

    v_bad = _post_json(
        client,
        "/api/rsa/verify",
        {"public_key": pub, "message": "pay 900 LKR", "signature": sig},
        tok,
    )
    assert v_bad.status_code == 200 and v_bad.get_json()["valid"] is False

    # Sinha-ROMix sealed private key flow (kdf="sinha")
    kg_sinha = _post_json(
        client,
        "/api/rsa/keygen",
        {
            "bits": 1024,
            "unsafe_small": True,
            "password": pp,
            "kdf": "sinha",
            "logn": 8,
            "passes": 1,
            "unsafe_low_cost": True,
        },
        tok,
    )
    assert kg_sinha.status_code == 200
    sk_pub = kg_sinha.get_json()["public_key"]
    sk_priv = kg_sinha.get_json()["private_key"]

    sk_ct = _post_json(
        client,
        "/api/rsa/encrypt",
        {"public_key": sk_pub, "plaintext": "romix-rsa-secret"},
        tok,
    ).get_json()["ciphertext"]

    # kdf="auto" refuses Sinha-ROMix sealed keys intentionally
    assert _post_json(
        client,
        "/api/rsa/decrypt",
        {"private_key": sk_priv, "ciphertext": sk_ct, "password": pp},
        tok,
    ).status_code == 400

    # Passing kdf="sinha" + matching logn/passes/unsafe_low_cost succeeds
    sk_dec = _post_json(
        client,
        "/api/rsa/decrypt",
        {
            "private_key": sk_priv,
            "ciphertext": sk_ct,
            "password": pp,
            "kdf": "sinha",
            "logn": 8,
            "passes": 1,
            "unsafe_low_cost": True,
        },
        tok,
    )
    assert sk_dec.status_code == 200
    assert sk_dec.get_json()["plaintext"] == "romix-rsa-secret"


def test_jwt_endpoints_sign_encrypt_nested_keyring_inspect_recode(client):
    tok = _csrf(client)

    # 1. Keygen & context-derived subkey
    kg1 = _post_json(client, "/api/jwt/keygen", {"kid": "k1", "group": 11}, tok)
    assert kg1.status_code == 200
    key1 = kg1.get_json()["key"]
    assert kg1.get_json()["kid"] == "k1"

    kg2 = _post_json(client, "/api/jwt/keygen", {"kid": "k2", "group": 11}, tok)
    key2 = kg2.get_json()["key"]

    derived = _post_json(
        client,
        "/api/jwt/derive",
        {"key": key1, "context": "billing-api", "kid": "bill-1"},
        tok,
    )
    assert derived.status_code == 200
    assert derived.get_json()["key"] != key1

    # 2. Encode & decode in sign, encrypt, and nested modes
    for mode in ("sign", "encrypt", "nested"):
        enc = _post_json(
            client,
            "/api/jwt/encode",
            {
                "key": key1,
                "kid": "k1",
                "mode": mode,
                "encoding": "sinhala",
                "alg": "SMAC144",
                "expires_in": "15m",
                "issuer": "sinha-api",
                "audience": "web",
                "subject": "user-42",
                "jti": True,
                "claims": {"role": "admin"},
            },
            tok,
        )
        assert enc.status_code == 200
        jwt_tok = enc.get_json()["token"]

        dec = _post_json(
            client,
            "/api/jwt/decode",
            {
                "token": jwt_tok,
                "keys": [{"key": key2, "kid": "k2"}, {"key": key1, "kid": "k1"}],
                "issuer": "sinha-api",
                "audience": "web",
                "subject": "user-42",
            },
            tok,
        )
        assert dec.status_code == 200
        d = dec.get_json()
        assert d["valid"] is True
        assert d["claims"]["role"] == "admin"
        assert d["claims"]["sub"] == "user-42"

    # 3. Inspect unverified, KeyRing with string keys (no kid), & recode
    signed_tok = _post_json(
        client,
        "/api/jwt/encode",
        {"key": key1, "mode": "sign", "encoding": "sinhala", "claims": {"scope": "read"}},
        tok,
    ).get_json()["token"]

    dec_ring = _post_json(
        client,
        "/api/jwt/decode",
        {"token": signed_tok, "keys": [key2, key1]},
        tok,
    )
    assert dec_ring.status_code == 200
    assert dec_ring.get_json()["claims"]["scope"] == "read"

    insp = _post_json(client, "/api/jwt/inspect", {"token": signed_tok}, tok)
    assert insp.status_code == 200
    assert insp.get_json()["verified"] is False
    assert insp.get_json()["claims"]["scope"] == "read"

    rec_b64 = _post_json(client, "/api/jwt/recode", {"token": signed_tok, "encoding": "b64"}, tok)
    assert rec_b64.status_code == 200
    b64_tok = rec_b64.get_json()["token"]
    assert b64_tok.isascii()

    # b64 token still verifies under the original key
    dec_b64 = _post_json(client, "/api/jwt/decode", {"token": b64_tok, "key": key1}, tok)
    assert dec_b64.status_code == 200
    assert dec_b64.get_json()["claims"]["scope"] == "read"

    # Wrong key fails verification with JWTError type
    bad = _post_json(client, "/api/jwt/decode", {"token": b64_tok, "key": key2}, tok)
    assert bad.status_code == 400
    assert bad.get_json()["error_type"] == "InvalidSignatureError"
