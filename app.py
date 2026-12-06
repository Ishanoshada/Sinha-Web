"""Flask web application for the Sinha Sinhala-encoded cryptographic toolkit."""

import hmac
import io
import os
from pathlib import Path
import secrets
import sys

from flask import Flask, jsonify, render_template, request, send_file
from werkzeug.middleware.proxy_fix import ProxyFix

try:
    import sinha
    import sinha.rsa  # noqa: F401
    import sinha.jwt  # noqa: F401
except ImportError:
    for _mod in [m for m in sys.modules if m == "sinha" or m.startswith("sinha.")]:
        del sys.modules[_mod]
    _sibling_repo = Path(__file__).resolve().parent.parent / "sinha"
    if _sibling_repo.is_dir():
        sys.path.insert(0, str(_sibling_repo))
    import sinha
    import sinha.rsa  # noqa: F401
    import sinha.jwt  # noqa: F401

from sinha import (
    ALPHABET,
    HASH_LETTERS,
    MIN_BITS,
    MIN_LOGN,
    RATE,
    ROUNDS,
    SinhaRoll,
    SinhaRSAError,
    TAG_LEN,
    WeakPasswordError,
    check_letters,
    correct_check,
    crack_time,
    decrypt,
    decrypt_pk,
    derive_key,
    encrypt,
    encrypt_pk,
    estimate_entropy,
    export_private,
    export_public,
    fingerprint,
    generate_key,
    generate_keypair,
    generate_passphrase,
    import_private,
    import_public,
    key_fingerprint,
    mac_verify,
    sign,
    sinha_hash,
    sinha_mac,
    verify,
    verify_check,
    with_check,
    xof,
)
from sinha.encoding import _from_letters, _to_letters
from sinha.jwt import (
    DEFAULT_ALG as JWT_DEFAULT_ALG,
    MAC_ALGS as JWT_MAC_ALGS,
    JWTError,
    KeyRing,
    SinhaKey,
    decode_complete as jwt_decode_complete,
    encode as jwt_encode,
    inspect_unverified as jwt_inspect_unverified,
    recode as jwt_recode,
    token_type as jwt_token_type,
)
from sinha.jwt.tokens import MAX_TOKEN_SIZE as JWT_MAX_TOKEN_SIZE
from sinha.rsa.constants import HARD_MIN_BITS as RSA_HARD_MIN_BITS, MIN_BITS as RSA_MIN_BITS
from sinha.rsa.keys import SCRYPT_AVAILABLE, SCRYPT_LOGN, SCRYPT_MIN_LOGN, SEAL_TAG

from security import (
    UnsupportedMediaError,
    ValidationError,
    get_csrf_token,
    init_security,
    optional_bool,
    optional_float,
    optional_int,
    parse_form_bool,
    parse_form_int,
    parse_form_str,
    require_json,
    require_str,
    sanitize_download_name,
)


def _env_int(name, default):
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return int(raw)


def _env_bool(name, default=False):
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_csv(name):
    raw = os.environ.get(name, "")
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def _resolve_crypto_params(mode, key, password, logn, passes, unsafe_low_cost, app):
    if mode not in {"key", "password", "dual"}:
        raise ValidationError("Mode must be one of: key, password, dual")

    use_key = mode in {"key", "dual"}
    use_pw = mode in {"password", "dual"}

    resolved_key = key.strip() if (use_key and key) else None
    resolved_pw = password if (use_pw and password) else None

    if use_key and not resolved_key:
        raise ValidationError("A 44-letter Sinhala key is required for this mode")
    if use_pw and not resolved_pw:
        raise ValidationError("A password or passphrase is required for this mode")

    if use_pw:
        allow_high = app.config.get("ALLOW_HIGH_COST", False)
        max_logn = app.config.get("MAX_WEB_LOGN", 14)
        max_passes = app.config.get("MAX_WEB_PASSES", 2)
        effective_max_logn = 22 if allow_high else max_logn
        effective_max_passes = 8 if allow_high else max_passes
        if logn < 8 or logn > effective_max_logn:
            raise ValidationError(
                f"KDF logn must be between 8 and {effective_max_logn} on this server"
            )
        if passes < 1 or passes > effective_max_passes:
            raise ValidationError(
                f"KDF passes must be between 1 and {effective_max_passes} on this server"
            )
        if not unsafe_low_cost and logn < MIN_LOGN:
            raise ValidationError(
                f"logn={logn} requires unsafe_low_cost=true (minimum standard cost is {MIN_LOGN})"
            )
    else:
        logn = MIN_LOGN
        passes = 1
        unsafe_low_cost = False

    return resolved_key, resolved_pw, logn, passes, unsafe_low_cost


def _check_sks1_header_cost(private_key_text, app):
    """Reject hostile scrypt log_n in SKS1 key headers before allocating memory."""
    blob = _from_letters(private_key_text)
    if len(blob) >= 5 and blob[:4] == SEAL_TAG:
        max_scrypt = app.config.get("MAX_WEB_SCRYPT_LOGN", 18)
        if blob[4] > max_scrypt:
            raise ValidationError(
                f"Private key scrypt logn={blob[4]} exceeds server limit ({max_scrypt})"
            )


def _resolve_rsa_kdf_params(kdf, password, scrypt_logn, logn, passes, unsafe_low_cost, app, *, is_seal):
    if kdf not in {"auto", "scrypt", "sinha"}:
        raise ValidationError("kdf must be one of: auto, scrypt, sinha")
    if password == "":
        password = None
    if password is None:
        return kdf, None, SCRYPT_LOGN, MIN_LOGN, 1, False

    allow_high = app.config.get("ALLOW_HIGH_COST", False)
    max_scrypt = 22 if allow_high else app.config.get("MAX_WEB_SCRYPT_LOGN", 18)
    if is_seal and not (SCRYPT_MIN_LOGN <= scrypt_logn <= max_scrypt):
        raise ValidationError(
            f"scrypt_logn must be between {SCRYPT_MIN_LOGN} and {max_scrypt} on this server"
        )
    if kdf == "sinha":
        max_logn = 22 if allow_high else app.config.get("MAX_WEB_LOGN", 14)
        max_passes = 8 if allow_high else app.config.get("MAX_WEB_PASSES", 2)
        if not (8 <= logn <= max_logn):
            raise ValidationError(
                f"KDF logn must be between 8 and {max_logn} on this server"
            )
        if not (1 <= passes <= max_passes):
            raise ValidationError(
                f"KDF passes must be between 1 and {max_passes} on this server"
            )
        if not unsafe_low_cost and logn < MIN_LOGN:
            raise ValidationError(
                f"logn={logn} requires unsafe_low_cost=true (minimum standard cost is {MIN_LOGN})"
            )
    return kdf, password, scrypt_logn, logn, passes, unsafe_low_cost


def _resolve_jwt_key(key_text, *, kid=None, context=None):
    sk = SinhaKey.from_sinha_key(key_text.strip(), kid=None if context else kid)
    if context:
        return sk.derive(context, kid=kid)
    return sk


def _optional_jwt_duration(data, field, default):
    if field not in data or data[field] is None or data[field] == "":
        return default
    val = data[field]
    if isinstance(val, bool) or not isinstance(val, (int, float, str)):
        raise ValidationError(f"Field '{field}' must be a number or duration string")
    if isinstance(val, str) and (len(val) > 64 or "\x00" in val):
        raise ValidationError(f"Field '{field}' is invalid")
    return val


def _optional_str_list(data, field, *, max_items=16, max_len=256):
    if field not in data or data[field] is None:
        return None
    val = data[field]
    if isinstance(val, str):
        if "\x00" in val or len(val) > max_len:
            raise ValidationError(f"Field '{field}' is invalid")
        return val
    if not isinstance(val, list) or len(val) > max_items:
        raise ValidationError(f"Field '{field}' must be a string or list of <= {max_items} strings")
    out = []
    for item in val:
        if not isinstance(item, str) or "\x00" in item or not item or len(item) > max_len:
            raise ValidationError(f"Field '{field}' entries must be non-empty strings")
        out.append(item)
    return out


def create_app(test_config=None):
    """Application factory creating a web-hardened Flask app for Sinha."""
    app = Flask(__name__, template_folder="templates", static_folder="static")

    cookie_secure = _env_bool("SINHA_COOKIE_SECURE", False)
    secret_key = os.environ.get("SINHA_WEB_SECRET_KEY") or secrets.token_bytes(32)

    app.config.from_mapping(
        SECRET_KEY=secret_key,
        MAX_CONTENT_LENGTH=_env_int("SINHA_MAX_CONTENT_LENGTH", 2 * 1024 * 1024),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=cookie_secure,
        SESSION_COOKIE_NAME="__Host-sinha_session" if cookie_secure else "sinha_session",
        HSTS_ENABLED=_env_bool("SINHA_HSTS", False),
        CSRF_ENABLED=True,
        RATE_LIMIT_ENABLED=True,
        RATE_LIMIT_DEFAULT=_env_int("SINHA_RATE_LIMIT_DEFAULT", 180),
        RATE_LIMIT_HEAVY=_env_int("SINHA_RATE_LIMIT_HEAVY", 60),
        MAX_WEB_LOGN=_env_int("SINHA_MAX_LOGN", 14),
        MAX_WEB_PASSES=_env_int("SINHA_MAX_PASSES", 2),
        MAX_WEB_RSA_BITS=_env_int("SINHA_MAX_RSA_BITS", 2048),
        MAX_WEB_SCRYPT_LOGN=_env_int("SINHA_MAX_SCRYPT_LOGN", 18),
        ALLOW_HIGH_COST=_env_bool("SINHA_ALLOW_HIGH_COST", False),
        TRUSTED_HOSTS=tuple(h.lower() for h in _env_csv("SINHA_TRUSTED_HOSTS")),
        TRUSTED_ORIGINS=_env_csv("SINHA_TRUSTED_ORIGINS"),
        PUBLIC_BASE_URL=os.environ.get("SINHA_BASE_URL", "https://sinha.ishanoshada.com").rstrip("/"),
        JSON_SORT_KEYS=False,
    )

    if test_config:
        app.config.update(test_config)

    default_proxies = 1 if _env_bool("VERCEL", False) else 0
    trust_proxies = _env_int("SINHA_TRUST_PROXIES", default_proxies)
    if trust_proxies > 0:
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=trust_proxies,
            x_proto=trust_proxies,
            x_host=trust_proxies,
        )

    init_security(app)

    @app.errorhandler(UnsupportedMediaError)
    def _handle_unsupported_media(err):
        return jsonify({"error": str(err)}), 415

    @app.get("/")
    def index():
        return render_template(
            "index.html",
            csrf_token=get_csrf_token(),
            sinha_version=sinha.__version__,
            max_logn=app.config["MAX_WEB_LOGN"],
            max_passes=app.config["MAX_WEB_PASSES"],
            max_upload_mb=round(app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024), 2),
            max_rsa_bits=app.config["MAX_WEB_RSA_BITS"],
            max_scrypt_logn=app.config["MAX_WEB_SCRYPT_LOGN"],
            scrypt_available=SCRYPT_AVAILABLE,
            base_url=app.config["PUBLIC_BASE_URL"],
        )

    @app.get("/health")
    def health():
        return jsonify({
            "status": "ok",
            "package": "sinha",
            "version": sinha.__version__,
        })

    @app.get("/api/info")
    def api_info():
        return jsonify({
            "name": "sinha-web",
            "package": "sinha",
            "version": sinha.__version__,
            "base_url": app.config["PUBLIC_BASE_URL"],
            "alphabet": "".join(ALPHABET),
            "alphabet_size": len(ALPHABET),
            "constants": {
                "rounds": ROUNDS,
                "rate_bytes": RATE,
                "tag_len_bytes": TAG_LEN,
                "hash_letters": HASH_LETTERS,
                "min_password_bits": MIN_BITS,
                "standard_min_logn": MIN_LOGN,
                "rsa_min_bits": RSA_MIN_BITS,
                "rsa_hard_min_bits": RSA_HARD_MIN_BITS,
                "scrypt_available": SCRYPT_AVAILABLE,
                "scrypt_default_logn": SCRYPT_LOGN,
                "jwt_default_alg": JWT_DEFAULT_ALG,
                "jwt_mac_algs": list(JWT_MAC_ALGS),
                "jwt_modes": ["sign", "encrypt", "nested"],
                "jwt_encodings": ["sinhala", "b64"],
                "jwt_max_token_size": JWT_MAX_TOKEN_SIZE,
            },
            "limits": {
                "max_content_length": app.config["MAX_CONTENT_LENGTH"],
                "max_web_logn": app.config["MAX_WEB_LOGN"],
                "max_web_passes": app.config["MAX_WEB_PASSES"],
                "max_web_rsa_bits": app.config["MAX_WEB_RSA_BITS"],
                "max_web_scrypt_logn": app.config["MAX_WEB_SCRYPT_LOGN"],
                "rate_limit_default_per_min": app.config["RATE_LIMIT_DEFAULT"],
                "rate_limit_heavy_per_min": app.config["RATE_LIMIT_HEAVY"],
            },
        })

    @app.get("/api/docs")
    def api_docs():
        base = app.config["PUBLIC_BASE_URL"]
        return jsonify({
            "base_url": base,
            "csrf": {
                "step_1": f"GET {base}/api/csrf-token (store session cookie + read csrf_token)",
                "step_2": "Send X-CSRF-Token header and session cookie on all POST requests",
            },
            "endpoints": [
                {"method": "GET", "path": "/health", "fn": "health", "description": "Service health check"},
                {"method": "GET", "path": "/api/info", "fn": "info", "description": "Toolkit constants, alphabet, and limits"},
                {"method": "GET", "path": "/api/docs", "fn": "docs", "description": "JSON API endpoint catalog"},
                {"method": "GET", "path": "/api/csrf-token", "fn": "csrf", "description": "Issue session CSRF token"},
                {"method": "POST", "path": "/api/keygen", "fn": "generate_key", "body": {"group": 11}},
                {"method": "POST", "path": "/api/passphrase", "fn": "generate_passphrase", "body": {"bits": 128, "per_word": 3}},
                {"method": "POST", "path": "/api/encrypt", "fn": "encrypt", "body": {"mode": "key|password|dual", "plaintext": "str", "key": "44-letter", "password": "str", "group": 8, "logn": 10, "passes": 1, "unsafe_low_cost": True, "allow_weak": False}},
                {"method": "POST", "path": "/api/decrypt", "fn": "decrypt", "body": {"mode": "key|password|dual", "ciphertext": "str", "key": "44-letter", "password": "str", "logn": 10, "passes": 1, "unsafe_low_cost": True}},
                {"method": "POST", "path": "/api/encrypt-file", "fn": "encrypt (bytes)", "content_type": "multipart/form-data", "fields": ["file", "mode", "key", "password", "group", "logn", "passes", "unsafe_low_cost", "allow_weak"]},
                {"method": "POST", "path": "/api/decrypt-file", "fn": "decrypt (bytes)", "content_type": "multipart/form-data", "fields": ["file", "mode", "key", "password", "logn", "passes", "unsafe_low_cost"]},
                {"method": "POST", "path": "/api/hash", "fn": "sinha_hash", "body": {"text": "str", "letters": 43, "group": 8, "normalize": True}},
                {"method": "POST", "path": "/api/hash-verify", "fn": "hash verify", "body": {"text": "str", "hash": "str", "letters": 43, "group": 8, "normalize": True}},
                {"method": "POST", "path": "/api/hash-file", "fn": "sinha_hash (bytes)", "content_type": "multipart/form-data", "fields": ["file", "letters", "group"]},
                {"method": "POST", "path": "/api/fingerprint", "fn": "fingerprint", "body": {"text": "str", "letters": 8}},
                {"method": "POST", "path": "/api/mac", "fn": "sinha_mac", "body": {"key": "str", "text": "str", "letters": 22}},
                {"method": "POST", "path": "/api/mac-verify", "fn": "mac_verify", "body": {"key": "str", "text": "str", "tag": "str", "letters": 22}},
                {"method": "POST", "path": "/api/roll/hash", "fn": "SinhaRoll.hash", "body": {"seed": "demo", "text": "str", "buckets": 1024}},
                {"method": "POST", "path": "/api/roll/bucket", "fn": "SinhaRoll.bucket", "body": {"seed": "demo", "text": "str", "buckets": 1024}},
                {"method": "POST", "path": "/api/roll/find", "fn": "SinhaRoll.find_all", "body": {"seed": "demo", "text": "str", "pattern": "str"}},
                {"method": "POST", "path": "/api/check/letters", "fn": "check_letters", "body": {"text": "sinhala-alphabet-str"}},
                {"method": "POST", "path": "/api/check/encode", "fn": "with_check", "body": {"text": "sinhala-alphabet-str"}},
                {"method": "POST", "path": "/api/check/verify", "fn": "verify_check", "body": {"text": "encoded-str"}},
                {"method": "POST", "path": "/api/check/correct", "fn": "correct_check", "body": {"text": "encoded-str"}},
                {"method": "POST", "path": "/api/password/check", "fn": "estimate_entropy + crack_time", "body": {"password": "str"}},
                {"method": "POST", "path": "/api/password/crack-time", "fn": "crack_time", "body": {"bits": 128, "guesses_per_sec": 10000000000}},
                {"method": "POST", "path": "/api/kdf/derive", "fn": "derive_key", "body": {"password": "str", "salt": "str", "logn": 10, "passes": 1}},
                {"method": "POST", "path": "/api/xof", "fn": "xof", "body": {"data": "str", "outlen": 32, "domain": 8}},
                {"method": "POST", "path": "/api/rsa/keygen", "fn": "generate_keypair + export_public/private", "body": {"bits": 2048, "password": None, "group": 8, "kdf": "auto", "scrypt_logn": 17, "allow_weak": False, "unsafe_small": False}},
                {"method": "POST", "path": "/api/rsa/fingerprint", "fn": "key_fingerprint", "body": {"public_key": "str", "letters": 16, "group": 4}},
                {"method": "POST", "path": "/api/rsa/encrypt", "fn": "encrypt_pk", "body": {"public_key": "str", "plaintext": "str", "group": 8}},
                {"method": "POST", "path": "/api/rsa/decrypt", "fn": "decrypt_pk", "body": {"private_key": "str", "ciphertext": "str", "password": None, "kdf": "auto", "logn": 10, "passes": 1, "unsafe_low_cost": True}},
                {"method": "POST", "path": "/api/rsa/sign", "fn": "sign", "body": {"private_key": "str", "message": "str", "password": None, "group": 8, "kdf": "auto", "logn": 10, "passes": 1, "unsafe_low_cost": True}},
                {"method": "POST", "path": "/api/rsa/verify", "fn": "verify", "body": {"public_key": "str", "message": "str", "signature": "str"}},
                {"method": "POST", "path": "/api/jwt/keygen", "fn": "SinhaKey.generate", "body": {"kid": None, "group": 11}},
                {"method": "POST", "path": "/api/jwt/derive", "fn": "SinhaKey.derive", "body": {"key": "44-letter", "context": "billing-api", "kid": None, "group": 11}},
                {"method": "POST", "path": "/api/jwt/encode", "fn": "jwt.encode", "body": {"claims": {"role": "admin"}, "key": "44-letter", "mode": "sign|encrypt|nested", "encoding": "sinhala|b64", "alg": "SMAC144|SMAC240", "expires_in": "15m", "issuer": None, "audience": None, "subject": None, "jti": True}},
                {"method": "POST", "path": "/api/jwt/decode", "fn": "jwt.decode_complete", "body": {"token": "str", "key": "44-letter", "keys": None, "encryption_key": None, "issuer": None, "audience": None, "subject": None, "require_exp": True, "leeway": 0}},
                {"method": "POST", "path": "/api/jwt/inspect", "fn": "jwt.inspect_unverified", "body": {"token": "str"}},
                {"method": "POST", "path": "/api/jwt/recode", "fn": "jwt.recode", "body": {"token": "str", "encoding": "b64|sinhala"}},
            ],
        })

    @app.get("/api/csrf-token")
    def api_csrf_token():
        return jsonify({"csrf_token": get_csrf_token()})

    @app.post("/api/keygen")
    def api_keygen():
        try:
            data = require_json() if request.data else {}
            group = optional_int(data, "group", 11, min_val=0, max_val=44)
            key = generate_key(group=group)
            return jsonify({"key": key, "bits": 256, "letters": 44})
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/passphrase")
    def api_passphrase():
        try:
            data = require_json() if request.data else {}
            bits = optional_int(data, "bits", 128, min_val=64, max_val=512)
            per_word = optional_int(data, "per_word", 3, min_val=1, max_val=8)
            phrase = generate_passphrase(bits=bits, per_word=per_word)
            return jsonify({
                "passphrase": phrase,
                "target_bits": bits,
                "estimated_bits": round(estimate_entropy(phrase), 1),
            })
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/encrypt")
    def api_encrypt():
        try:
            data = require_json()
            mode = require_str(data, "mode", required=False) or "key"
            plaintext = require_str(data, "plaintext", allow_empty=True, max_len=512_000)
            key = require_str(data, "key", required=False, allow_empty=True, max_len=256)
            password = require_str(data, "password", required=False, allow_empty=True, max_len=4096)
            group = optional_int(data, "group", 8, min_val=0, max_val=64)
            logn = optional_int(data, "logn", 10, min_val=8, max_val=22)
            passes = optional_int(data, "passes", 1, min_val=1, max_val=8)
            allow_weak = optional_bool(data, "allow_weak", False)
            unsafe_low_cost = optional_bool(data, "unsafe_low_cost", True)

            r_key, r_pw, r_logn, r_passes, r_low = _resolve_crypto_params(
                mode, key, password, logn, passes, unsafe_low_cost, app
            )
            token = encrypt(
                plaintext,
                password=r_pw,
                key=r_key,
                logn=r_logn,
                passes=r_passes,
                group=group,
                allow_weak=allow_weak,
                unsafe_low_cost=r_low,
            )
            return jsonify({
                "ciphertext": token,
                "mode": mode,
                "logn": r_logn if r_pw else None,
                "passes": r_passes if r_pw else None,
                "unsafe_low_cost": r_low if r_pw else False,
            })
        except (ValidationError, WeakPasswordError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/decrypt")
    def api_decrypt():
        try:
            data = require_json()
            mode = require_str(data, "mode", required=False) or "key"
            ciphertext = require_str(data, "ciphertext", max_len=1_024_000)
            key = require_str(data, "key", required=False, allow_empty=True, max_len=256)
            password = require_str(data, "password", required=False, allow_empty=True, max_len=4096)
            logn = optional_int(data, "logn", 10, min_val=8, max_val=22)
            passes = optional_int(data, "passes", 1, min_val=1, max_val=8)
            unsafe_low_cost = optional_bool(data, "unsafe_low_cost", True)

            r_key, r_pw, r_logn, r_passes, r_low = _resolve_crypto_params(
                mode, key, password, logn, passes, unsafe_low_cost, app
            )
            plaintext = decrypt(
                ciphertext,
                password=r_pw,
                key=r_key,
                logn=r_logn,
                passes=r_passes,
                as_str=True,
                unsafe_low_cost=r_low,
            )
            return jsonify({"plaintext": plaintext, "mode": mode})
        except (ValidationError, UnicodeDecodeError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/encrypt-file")
    def api_encrypt_file():
        try:
            uploaded = request.files.get("file")
            if uploaded is None or not uploaded.filename:
                raise ValidationError("No file provided")
            raw_bytes = uploaded.read()
            mode = (parse_form_str(request.form.get("mode"), "mode", max_len=16) or "key").strip()
            key = parse_form_str(request.form.get("key"), "key", max_len=256)
            password = parse_form_str(request.form.get("password"), "password", max_len=4096)
            group = parse_form_int(request.form.get("group"), "group", 8, min_val=0, max_val=64)
            logn = parse_form_int(request.form.get("logn"), "logn", 10, min_val=8, max_val=22)
            passes = parse_form_int(request.form.get("passes"), "passes", 1, min_val=1, max_val=8)
            allow_weak = parse_form_bool(request.form.get("allow_weak"), False)
            unsafe_low_cost = parse_form_bool(request.form.get("unsafe_low_cost"), True)

            r_key, r_pw, r_logn, r_passes, r_low = _resolve_crypto_params(
                mode, key, password, logn, passes, unsafe_low_cost, app
            )
            token = encrypt(
                raw_bytes,
                password=r_pw,
                key=r_key,
                logn=r_logn,
                passes=r_passes,
                group=group,
                allow_weak=allow_weak,
                unsafe_low_cost=r_low,
            )
            safe_name = sanitize_download_name(uploaded.filename, fallback="secret")
            buf = io.BytesIO(token.encode("utf-8"))
            return send_file(
                buf,
                mimetype="text/plain; charset=utf-8",
                as_attachment=True,
                download_name=f"{safe_name}.sinha.txt",
            )
        except (ValidationError, WeakPasswordError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/decrypt-file")
    def api_decrypt_file():
        try:
            uploaded = request.files.get("file")
            if uploaded is None or not uploaded.filename:
                raise ValidationError("No file provided")
            raw_uploaded = uploaded.read()
            if not raw_uploaded:
                raise ValidationError("Uploaded file is empty")
            token_text = raw_uploaded.decode("utf-8")
            mode = (parse_form_str(request.form.get("mode"), "mode", max_len=16) or "key").strip()
            key = parse_form_str(request.form.get("key"), "key", max_len=256)
            password = parse_form_str(request.form.get("password"), "password", max_len=4096)
            logn = parse_form_int(request.form.get("logn"), "logn", 10, min_val=8, max_val=22)
            passes = parse_form_int(request.form.get("passes"), "passes", 1, min_val=1, max_val=8)
            unsafe_low_cost = parse_form_bool(request.form.get("unsafe_low_cost"), True)

            r_key, r_pw, r_logn, r_passes, r_low = _resolve_crypto_params(
                mode, key, password, logn, passes, unsafe_low_cost, app
            )
            plaintext_bytes = decrypt(
                token_text,
                password=r_pw,
                key=r_key,
                logn=r_logn,
                passes=r_passes,
                as_str=False,
                unsafe_low_cost=r_low,
            )
            safe_name = sanitize_download_name(uploaded.filename, fallback="decrypted.bin")
            if safe_name.endswith(".sinha.txt"):
                safe_name = safe_name[:-10] or "decrypted.bin"
            elif safe_name.endswith(".sinha"):
                safe_name = safe_name[:-6] or "decrypted.bin"
            else:
                safe_name = f"{safe_name}.dec"
            return send_file(
                io.BytesIO(plaintext_bytes),
                mimetype="application/octet-stream",
                as_attachment=True,
                download_name=safe_name,
            )
        except (ValidationError, UnicodeDecodeError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/hash")
    def api_hash():
        try:
            data = require_json()
            text = require_str(data, "text", allow_empty=True, max_len=512_000)
            letters = optional_int(data, "letters", 43, min_val=1, max_val=128)
            group = optional_int(data, "group", 8, min_val=0, max_val=64)
            normalize = optional_bool(data, "normalize", True)
            digest = sinha_hash(text, letters=letters, group=group, normalize=normalize)
            fp = fingerprint(text, letters=8)
            return jsonify({"hash": digest, "fingerprint": fp, "letters": letters})
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/hash-verify")
    def api_hash_verify():
        try:
            data = require_json()
            text = require_str(data, "text", allow_empty=True, max_len=512_000)
            expected_hash = require_str(data, "hash", max_len=512)
            clean_expected = "".join(expected_hash.split())
            if not clean_expected:
                raise ValidationError("Field 'hash' must not be empty")
            inferred_letters = len(clean_expected) if 1 <= len(clean_expected) <= 128 else 43
            letters = optional_int(data, "letters", inferred_letters, min_val=1, max_val=128)
            group = optional_int(data, "group", 8, min_val=0, max_val=64)
            normalize = optional_bool(data, "normalize", True)
            computed_raw = sinha_hash(text, letters=letters, group=0, normalize=normalize)
            computed_grouped = sinha_hash(text, letters=letters, group=group, normalize=normalize)
            valid = hmac.compare_digest(
                computed_raw.encode("utf-8"),
                clean_expected.encode("utf-8"),
            )
            return jsonify({
                "valid": valid,
                "computed": computed_grouped,
                "letters": letters,
            })
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/hash-file")
    def api_hash_file():
        try:
            uploaded = request.files.get("file")
            if uploaded is None or not uploaded.filename:
                raise ValidationError("No file provided")
            raw_bytes = uploaded.read()
            letters = parse_form_int(request.form.get("letters"), "letters", 43, min_val=1, max_val=128)
            group = parse_form_int(request.form.get("group"), "group", 8, min_val=0, max_val=64)
            digest = sinha_hash(raw_bytes, letters=letters, group=group)
            fp = fingerprint(raw_bytes, letters=8)
            return jsonify({
                "filename": sanitize_download_name(uploaded.filename, fallback="file"),
                "size": len(raw_bytes),
                "hash": digest,
                "fingerprint": fp,
            })
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/fingerprint")
    def api_fingerprint():
        try:
            data = require_json()
            text = require_str(data, "text", allow_empty=True, max_len=512_000)
            letters = optional_int(data, "letters", 8, min_val=1, max_val=43)
            fp = fingerprint(text, letters=letters)
            return jsonify({"fingerprint": fp, "letters": letters})
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/mac")
    def api_mac():
        try:
            data = require_json()
            key = require_str(data, "key", max_len=8192)
            text = require_str(data, "text", allow_empty=True, max_len=512_000)
            letters = optional_int(data, "letters", 22, min_val=4, max_val=64)
            tag = sinha_mac(key, text, letters=letters)
            return jsonify({"mac": tag, "letters": letters})
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/mac-verify")
    def api_mac_verify():
        try:
            data = require_json()
            key = require_str(data, "key", max_len=8192)
            text = require_str(data, "text", allow_empty=True, max_len=512_000)
            tag = require_str(data, "tag", max_len=256)
            letters = optional_int(data, "letters", 22, min_val=4, max_val=64)
            valid = mac_verify(key, text, tag.strip(), letters=letters)
            return jsonify({"valid": valid})
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/roll/hash")
    def api_roll_hash():
        try:
            data = require_json()
            seed = require_str(data, "seed", required=False, allow_empty=True, max_len=1024)
            text = require_str(data, "text", allow_empty=True, max_len=512_000)
            buckets = optional_int(data, "buckets", 1024, min_val=1, max_val=1_000_000)
            roller = SinhaRoll(seed=seed if seed is not None else "demo")
            digest = roller.hash(text)
            bucket = roller.bucket_of(digest, buckets)
            return jsonify({"hash": digest, "bucket": bucket, "buckets": buckets})
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/roll/bucket")
    def api_roll_bucket():
        try:
            data = require_json()
            seed = require_str(data, "seed", required=False, allow_empty=True, max_len=1024)
            text = require_str(data, "text", allow_empty=True, max_len=512_000)
            buckets = optional_int(data, "buckets", 1024, min_val=1, max_val=1_000_000)
            roller = SinhaRoll(seed=seed if seed is not None else "demo")
            digest = roller.hash(text)
            bucket = roller.bucket_of(digest, buckets)
            return jsonify({"bucket": bucket, "buckets": buckets, "hash": digest})
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/roll/find")
    def api_roll_find():
        try:
            data = require_json()
            seed = require_str(data, "seed", required=False, allow_empty=True, max_len=1024)
            text = require_str(data, "text", allow_empty=True, max_len=512_000)
            pattern = require_str(data, "pattern", max_len=10_000)
            roller = SinhaRoll(seed=seed if seed is not None else "demo")
            hits = roller.find_all(text, pattern)
            return jsonify({"positions": hits, "count": len(hits)})
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/check/letters")
    def api_check_letters():
        try:
            data = require_json()
            text = require_str(data, "text", max_len=1024)
            clean = "".join(ch for ch in text if not ch.isspace())
            return jsonify({"check": check_letters(clean)})
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/check/encode")
    def api_check_encode():
        try:
            data = require_json()
            text = require_str(data, "text", max_len=1024)
            clean = "".join(ch for ch in text if not ch.isspace())
            return jsonify({
                "encoded": with_check(clean),
                "check": check_letters(clean),
            })
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/check/verify")
    def api_check_verify():
        try:
            data = require_json()
            text = require_str(data, "text", max_len=1024)
            return jsonify({"valid": verify_check(text)})
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/check/correct")
    def api_check_correct():
        try:
            data = require_json()
            text = require_str(data, "text", max_len=1024)
            fixed, status = correct_check(text)
            return jsonify({"corrected": fixed, "status": status})
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/password/check")
    def api_password_check():
        try:
            data = require_json()
            password = require_str(data, "password", allow_empty=True, max_len=4096)
            bits = estimate_entropy(password)
            return jsonify({
                "entropy_bits": round(bits, 1),
                "min_bits": MIN_BITS,
                "meets_minimum": bits >= MIN_BITS,
                "crack_time_offline": crack_time(bits, 1e10),
                "crack_time_online": crack_time(bits, 100),
            })
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/password/crack-time")
    def api_password_crack_time():
        try:
            data = require_json()
            bits = optional_float(data, "bits", 128.0, min_val=0.0, max_val=4096.0)
            guesses_per_sec = optional_float(
                data, "guesses_per_sec", 1e10, min_val=1e-6, max_val=1e30
            )
            return jsonify({
                "bits": bits,
                "guesses_per_sec": guesses_per_sec,
                "crack_time": crack_time(bits, guesses_per_sec),
            })
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/kdf/derive")
    def api_kdf_derive():
        try:
            data = require_json()
            password = require_str(data, "password", allow_empty=True, max_len=4096)
            salt = require_str(data, "salt", allow_empty=True, max_len=1024)
            allow_high = app.config.get("ALLOW_HIGH_COST", False)
            max_logn = 22 if allow_high else app.config.get("MAX_WEB_LOGN", 14)
            max_passes = 8 if allow_high else app.config.get("MAX_WEB_PASSES", 2)
            logn = optional_int(data, "logn", 10, min_val=8, max_val=max_logn)
            passes = optional_int(data, "passes", 1, min_val=1, max_val=max_passes)
            derived = derive_key(password.encode("utf-8"), salt.encode("utf-8"), logn, passes)
            letters = _to_letters(derived + xof(derived, 1, 4))
            return jsonify({
                "key_hex": derived.hex(),
                "key_letters": letters,
                "logn": logn,
                "passes": passes,
            })
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/xof")
    def api_xof():
        try:
            data = require_json()
            payload = require_str(data, "data", allow_empty=True, max_len=512_000)
            outlen = optional_int(data, "outlen", 32, min_val=1, max_val=1024)
            domain = optional_int(data, "domain", 8, min_val=0, max_val=255)
            raw = xof(payload.encode("utf-8"), outlen, domain)
            padded = raw + b"\x00" * (-len(raw) % 3)
            return jsonify({
                "hex": raw.hex(),
                "letters": _to_letters(padded),
                "outlen": outlen,
                "domain": domain,
            })
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/rsa/keygen")
    def api_rsa_keygen():
        try:
            data = require_json() if request.data else {}
            allow_high = app.config.get("ALLOW_HIGH_COST", False)
            max_bits = 4096 if allow_high else app.config.get("MAX_WEB_RSA_BITS", 2048)
            bits = optional_int(data, "bits", RSA_MIN_BITS, min_val=RSA_HARD_MIN_BITS, max_val=max_bits)
            if bits % 16:
                raise ValidationError("Field 'bits' must be a multiple of 16")
            unsafe_small = optional_bool(data, "unsafe_small", False)
            if bits < RSA_MIN_BITS and not unsafe_small:
                raise ValidationError(
                    f"bits must be >= {RSA_MIN_BITS} (set unsafe_small=true for >= {RSA_HARD_MIN_BITS})"
                )
            group = optional_int(data, "group", 8, min_val=0, max_val=64)
            password = require_str(data, "password", required=False, allow_empty=True, max_len=4096)
            kdf = require_str(data, "kdf", required=False) or "auto"
            scrypt_logn = optional_int(data, "scrypt_logn", SCRYPT_LOGN, min_val=SCRYPT_MIN_LOGN, max_val=22)
            logn = optional_int(data, "logn", 10, min_val=8, max_val=22)
            passes = optional_int(data, "passes", 1, min_val=1, max_val=8)
            allow_weak = optional_bool(data, "allow_weak", False)
            unsafe_low_cost = optional_bool(data, "unsafe_low_cost", True)

            r_kdf, r_pw, r_scrypt, r_logn, r_passes, r_low = _resolve_rsa_kdf_params(
                kdf, password, scrypt_logn, logn, passes, unsafe_low_cost, app, is_seal=True
            )
            public, private = generate_keypair(bits, unsafe_small=unsafe_small)
            pub_text = export_public(public, group=group)
            priv_text = export_private(
                private,
                password=r_pw,
                group=group,
                kdf=r_kdf,
                scrypt_logn=r_scrypt,
                logn=r_logn,
                passes=r_passes,
                allow_weak=allow_weak,
                unsafe_low_cost=r_low,
            )
            return jsonify({
                "public_key": pub_text,
                "private_key": priv_text,
                "fingerprint": key_fingerprint(public),
                "bits": public.bits,
                "sealed": r_pw is not None,
                "kdf": r_kdf if r_pw is not None else None,
            })
        except (ValidationError, WeakPasswordError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/rsa/fingerprint")
    def api_rsa_fingerprint():
        try:
            data = require_json()
            pub_text = require_str(data, "public_key", max_len=32_768)
            letters = optional_int(data, "letters", 16, min_val=4, max_val=43)
            group = optional_int(data, "group", 4, min_val=0, max_val=64)
            public = import_public(pub_text)
            return jsonify({
                "fingerprint": key_fingerprint(public, letters=letters, group=group),
                "bits": public.bits,
                "letters": letters,
            })
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/rsa/encrypt")
    def api_rsa_encrypt():
        try:
            data = require_json()
            pub_text = require_str(data, "public_key", max_len=32_768)
            plaintext = require_str(data, "plaintext", allow_empty=True, max_len=512_000)
            group = optional_int(data, "group", 8, min_val=0, max_val=64)
            public = import_public(pub_text)
            token = encrypt_pk(plaintext, public, group=group)
            return jsonify({"ciphertext": token, "bits": public.bits})
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/rsa/decrypt")
    def api_rsa_decrypt():
        try:
            data = require_json()
            priv_text = require_str(data, "private_key", max_len=65_536)
            ciphertext = require_str(data, "ciphertext", max_len=1_024_000)
            password = require_str(data, "password", required=False, allow_empty=True, max_len=4096)
            kdf = require_str(data, "kdf", required=False) or "auto"
            logn = optional_int(data, "logn", 10, min_val=8, max_val=22)
            passes = optional_int(data, "passes", 1, min_val=1, max_val=8)
            unsafe_low_cost = optional_bool(data, "unsafe_low_cost", True)

            _check_sks1_header_cost(priv_text, app)
            r_kdf, r_pw, _r_scrypt, r_logn, r_passes, r_low = _resolve_rsa_kdf_params(
                kdf, password, SCRYPT_LOGN, logn, passes, unsafe_low_cost, app, is_seal=False
            )
            private = import_private(
                priv_text,
                password=r_pw,
                kdf=r_kdf,
                logn=r_logn,
                passes=r_passes,
                unsafe_low_cost=r_low,
            )
            plaintext = decrypt_pk(ciphertext, private, as_str=True)
            return jsonify({"plaintext": plaintext})
        except (ValidationError, SinhaRSAError, UnicodeDecodeError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/rsa/sign")
    def api_rsa_sign():
        try:
            data = require_json()
            priv_text = require_str(data, "private_key", max_len=65_536)
            message = require_str(data, "message", allow_empty=True, max_len=512_000)
            password = require_str(data, "password", required=False, allow_empty=True, max_len=4096)
            group = optional_int(data, "group", 8, min_val=0, max_val=64)
            kdf = require_str(data, "kdf", required=False) or "auto"
            logn = optional_int(data, "logn", 10, min_val=8, max_val=22)
            passes = optional_int(data, "passes", 1, min_val=1, max_val=8)
            unsafe_low_cost = optional_bool(data, "unsafe_low_cost", True)

            _check_sks1_header_cost(priv_text, app)
            r_kdf, r_pw, _r_scrypt, r_logn, r_passes, r_low = _resolve_rsa_kdf_params(
                kdf, password, SCRYPT_LOGN, logn, passes, unsafe_low_cost, app, is_seal=False
            )
            private = import_private(
                priv_text,
                password=r_pw,
                kdf=r_kdf,
                logn=r_logn,
                passes=r_passes,
                unsafe_low_cost=r_low,
            )
            signature = sign(message, private, group=group)
            return jsonify({"signature": signature, "bits": private.public.bits})
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/rsa/verify")
    def api_rsa_verify():
        try:
            data = require_json()
            pub_text = require_str(data, "public_key", max_len=32_768)
            message = require_str(data, "message", allow_empty=True, max_len=512_000)
            signature = require_str(data, "signature", max_len=65_536)
            public = import_public(pub_text)
            valid = verify(message, signature, public)
            return jsonify({"valid": valid, "bits": public.bits})
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/jwt/keygen")
    def api_jwt_keygen():
        try:
            data = require_json() if request.data else {}
            kid = require_str(data, "kid", required=False, allow_empty=False, max_len=64)
            group = optional_int(data, "group", 11, min_val=0, max_val=44)
            sk = SinhaKey.generate(kid=kid)
            return jsonify({
                "key": sk.to_sinha_key(group=group),
                "kid": sk.kid,
                "fingerprint": sk.fingerprint,
                "key_id": sk.key_id,
            })
        except (ValidationError, JWTError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/jwt/derive")
    def api_jwt_derive():
        try:
            data = require_json()
            key_text = require_str(data, "key", max_len=256)
            context = require_str(data, "context", max_len=256)
            kid = require_str(data, "kid", required=False, allow_empty=False, max_len=64)
            group = optional_int(data, "group", 11, min_val=0, max_val=44)
            sub = _resolve_jwt_key(key_text, kid=kid, context=context)
            return jsonify({
                "key": sub.to_sinha_key(group=group),
                "kid": sub.kid,
                "fingerprint": sub.fingerprint,
                "key_id": sub.key_id,
            })
        except (ValidationError, JWTError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/jwt/encode")
    def api_jwt_encode():
        try:
            data = require_json()
            claims = data.get("claims", {})
            if claims is None:
                claims = {}
            if not isinstance(claims, dict):
                raise ValidationError("Field 'claims' must be a JSON object")
            headers = data.get("headers")
            if headers is not None and not isinstance(headers, dict):
                raise ValidationError("Field 'headers' must be a JSON object")
            key_text = require_str(data, "key", max_len=256)
            kid = require_str(data, "kid", required=False, allow_empty=False, max_len=64)
            context = require_str(data, "context", required=False, allow_empty=False, max_len=256)
            mode = require_str(data, "mode", required=False) or "sign"
            alg = require_str(data, "alg", required=False) or JWT_DEFAULT_ALG
            encoding = require_str(data, "encoding", required=False) or "sinhala"
            enc_key_text = require_str(
                data, "encryption_key", required=False, allow_empty=True, max_len=256
            )
            issuer = require_str(data, "issuer", required=False, allow_empty=False, max_len=256)
            subject = require_str(data, "subject", required=False, allow_empty=False, max_len=256)
            audience = _optional_str_list(data, "audience")
            expires_in = _optional_jwt_duration(data, "expires_in", 3600)
            not_before = _optional_jwt_duration(data, "not_before", None)
            jti_raw = data.get("jti", False)
            if not isinstance(jti_raw, (bool, str)):
                raise ValidationError("Field 'jti' must be a boolean or string")
            if isinstance(jti_raw, str) and ("\x00" in jti_raw or len(jti_raw) > 128):
                raise ValidationError("Field 'jti' is invalid")

            sk = _resolve_jwt_key(key_text, kid=kid, context=context)
            enc_sk = (
                _resolve_jwt_key(enc_key_text, kid=kid, context=context)
                if enc_key_text
                else None
            )
            token = jwt_encode(
                claims,
                sk,
                mode=mode,
                encryption_key=enc_sk,
                expires_in=expires_in,
                not_before=not_before,
                issuer=issuer,
                audience=audience,
                subject=subject,
                jti=jti_raw,
                headers=headers,
                alg=alg,
                encoding=encoding,
            )
            return jsonify({
                "token": token,
                "mode": mode,
                "encoding": encoding,
                "alg": alg if mode != "encrypt" else "SAEAD",
                "kid": sk.kid,
                "fingerprint": sk.fingerprint,
            })
        except (ValidationError, JWTError, ValueError, TypeError) as exc:
            body = {"error": str(exc)}
            if isinstance(exc, JWTError):
                body["error_type"] = type(exc).__name__
            return jsonify(body), 400

    @app.post("/api/jwt/decode")
    def api_jwt_decode():
        try:
            data = require_json()
            token = require_str(data, "token", max_len=JWT_MAX_TOKEN_SIZE)
            key_text = require_str(data, "key", required=False, allow_empty=True, max_len=256)
            keys_list = data.get("keys")
            context = require_str(data, "context", required=False, allow_empty=False, max_len=256)
            enc_key_text = require_str(
                data, "encryption_key", required=False, allow_empty=True, max_len=256
            )

            if keys_list is not None:
                if not isinstance(keys_list, list) or not keys_list or len(keys_list) > 10:
                    raise ValidationError("Field 'keys' must be a non-empty list of <= 10 keys")
                ring = KeyRing()
                for item in keys_list:
                    if isinstance(item, str):
                        item_key, item_kid = item, None
                    elif isinstance(item, dict):
                        item_key = item.get("key")
                        item_kid_raw = item.get("kid")
                        if item_kid_raw is not None and (not isinstance(item_kid_raw, str) or len(item_kid_raw) > 64 or "\x00" in item_kid_raw):
                            raise ValidationError("Each entry 'kid' in 'keys' must be a string <= 64 chars")
                        item_kid = item_kid_raw.strip() if isinstance(item_kid_raw, str) and item_kid_raw.strip() else None
                    else:
                        raise ValidationError("Each entry in 'keys' must be a Sinhala key string or {key, kid} object")
                    if not isinstance(item_key, str) or "\x00" in item_key or len(item_key) > 256:
                        raise ValidationError("Each entry in 'keys' must contain a valid Sinhala key string")
                    ring.add(_resolve_jwt_key(item_key, kid=item_kid, context=context))
                verifier = ring
            elif key_text:
                verifier = _resolve_jwt_key(key_text, context=context)
            else:
                raise ValidationError("Provide 'key' or 'keys'")

            enc_sk = _resolve_jwt_key(enc_key_text, context=context) if enc_key_text else None
            accept = _optional_str_list(data, "accept", max_items=3) or ("signed", "encrypted", "nested")
            algorithms = _optional_str_list(data, "algorithms", max_items=4) or tuple(JWT_MAC_ALGS)
            issuer = _optional_str_list(data, "issuer")
            audience = _optional_str_list(data, "audience")
            subject = require_str(data, "subject", required=False, allow_empty=False, max_len=256)
            required = _optional_str_list(data, "required", max_items=20) or ()
            require_exp = optional_bool(data, "require_exp", True)
            leeway = _optional_jwt_duration(data, "leeway", 0)
            max_age = _optional_jwt_duration(data, "max_age", None)

            tok = jwt_decode_complete(
                token.strip(),
                verifier,
                encryption_key=enc_sk,
                accept=accept,
                algorithms=algorithms,
                issuer=issuer,
                audience=audience,
                subject=subject,
                required=required,
                require_exp=require_exp,
                leeway=leeway,
                max_age=max_age,
            )
            return jsonify({
                "valid": True,
                "kind": tok.kind,
                "header": tok.header,
                "claims": tok.claims,
                "inner_header": tok.inner_header,
                "key_id": tok.key_id,
            })
        except (ValidationError, JWTError, ValueError, TypeError) as exc:
            body = {"error": str(exc)}
            if isinstance(exc, JWTError):
                body["error_type"] = type(exc).__name__
            return jsonify(body), 400

    @app.post("/api/jwt/inspect")
    def api_jwt_inspect():
        try:
            data = require_json()
            token = require_str(data, "token", max_len=JWT_MAX_TOKEN_SIZE).strip()
            kind = jwt_token_type(token)
            info = jwt_inspect_unverified(token)
            return jsonify({
                "kind": kind,
                "encoding": info["encoding"],
                "header": info["header"],
                "claims": info.get("claims"),
                "verified": False,
            })
        except (ValidationError, JWTError, ValueError) as exc:
            body = {"error": str(exc)}
            if isinstance(exc, JWTError):
                body["error_type"] = type(exc).__name__
            return jsonify(body), 400

    @app.post("/api/jwt/recode")
    def api_jwt_recode():
        try:
            data = require_json()
            token = require_str(data, "token", max_len=JWT_MAX_TOKEN_SIZE).strip()
            encoding = require_str(data, "encoding", max_len=16)
            recoded = jwt_recode(token, encoding)
            return jsonify({"token": recoded, "encoding": encoding})
        except (ValidationError, JWTError, ValueError) as exc:
            body = {"error": str(exc)}
            if isinstance(exc, JWTError):
                body["error_type"] = type(exc).__name__
            return jsonify(body), 400

    return app


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("SINHA_HOST", "127.0.0.1")
    port = _env_int("SINHA_PORT", 5000)
    app.run(host=host, port=port, debug=False)
