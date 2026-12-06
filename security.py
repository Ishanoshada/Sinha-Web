"""Web security controls for the Sinha Flask application."""

from collections import deque
import hmac
import math
import os
import secrets
import threading
import time
from urllib.parse import urlparse

from flask import jsonify, request, session
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename


class ValidationError(ValueError):
    """Raised when incoming API input fails schema or bounds validation."""


class UnsupportedMediaError(Exception):
    """Raised when an endpoint expects JSON and receives another media type."""


class RateLimiter:
    """Thread-safe bounded in-memory sliding-window rate limiter keyed by IP."""

    def __init__(self, window_seconds=60, max_keys=10_000):
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._buckets = {}
        self._lock = threading.Lock()
        self._last_cleanup = time.monotonic()

    def allow(self, key, limit):
        """Record an attempt for ``key`` and return ``(allowed, retry_after_sec)``."""
        if limit <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            if now - self._last_cleanup > self.window_seconds:
                stale = [
                    k for k, timestamps in self._buckets.items()
                    if not timestamps or timestamps[-1] <= cutoff
                ]
                for k in stale:
                    del self._buckets[k]
                self._last_cleanup = now

            timestamps = self._buckets.get(key)
            if timestamps is None:
                if len(self._buckets) >= self.max_keys:
                    oldest_key = next(iter(self._buckets))
                    del self._buckets[oldest_key]
                timestamps = deque()
                self._buckets[key] = timestamps

            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()

            if len(timestamps) >= limit:
                retry_after = max(1, int(self.window_seconds - (now - timestamps[0])) + 1)
                return False, retry_after

            timestamps.append(now)
            return True, 0


def get_csrf_token():
    """Return the per-session CSRF token, creating one if absent."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def _extract_csrf_token():
    header_token = request.headers.get("X-CSRF-Token")
    if header_token:
        return header_token
    if "csrf_token" in request.form:
        return request.form.get("csrf_token", "")
    return ""


def _client_ip():
    return request.remote_addr or "unknown"


def _is_same_origin_request(app):
    """Defense-in-depth browser Origin / Referer / Sec-Fetch-Site validation."""
    fetch_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
    if fetch_site == "cross-site":
        return False

    trusted_origins = set(app.config.get("TRUSTED_ORIGINS") or ())
    host_netloc = request.host

    origin = request.headers.get("Origin")
    if origin is not None:
        if origin == "null":
            return False
        parsed = urlparse(origin)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            return False
        return parsed.netloc == host_netloc or origin in trusted_origins

    referer = request.headers.get("Referer")
    if referer is not None:
        parsed = urlparse(referer)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            return False
        origin_part = f"{parsed.scheme}://{parsed.netloc}"
        return parsed.netloc == host_netloc or origin_part in trusted_origins

    return True


def _is_trusted_host(app):
    host = request.host
    if not host or any(ch in host for ch in "\r\n\t \x00/\\@"):
        return False
    trusted = app.config.get("TRUSTED_HOSTS")
    if not trusted:
        return True
    hostname = host.split(":", 1)[0].lower()
    return host.lower() in trusted or hostname in trusted


def sanitize_download_name(filename, fallback="file"):
    """Sanitize a user-supplied filename for safe Content-Disposition headers."""
    if not filename or "\x00" in filename:
        return fallback
    base = os.path.basename(filename.replace("\\", "/"))
    cleaned = secure_filename(base).lstrip(".")
    if not cleaned:
        return fallback
    cleaned = cleaned.replace("\r", "").replace("\n", "").replace('"', "").replace(";", "")
    return cleaned[:128] or fallback


def init_security(app):
    """Attach Host, Origin, CSRF, rate limiting, security headers, and error handlers."""
    limiter = RateLimiter(window_seconds=60)
    app.extensions["rate_limiter"] = limiter

    heavy_endpoints = {
        "api_encrypt",
        "api_decrypt",
        "api_encrypt_file",
        "api_decrypt_file",
        "api_kdf_derive",
        "api_rsa_keygen",
        "api_rsa_decrypt",
        "api_rsa_sign",
    }

    @app.before_request
    def _enforce_security_guards():
        if not _is_trusted_host(app):
            return jsonify({"error": "Untrusted Host header"}), 400

        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            if not _is_same_origin_request(app):
                return jsonify({"error": "Cross-origin request rejected"}), 403

            if app.config.get("CSRF_ENABLED", True):
                expected = session.get("_csrf_token", "")
                provided = _extract_csrf_token()
                if not expected or not provided or not hmac.compare_digest(
                    provided.encode("utf-8"), expected.encode("utf-8")
                ):
                    return jsonify({"error": "Invalid or missing CSRF token"}), 403

        if app.config.get("RATE_LIMIT_ENABLED", True) and request.path.startswith("/api/"):
            is_heavy = request.endpoint in heavy_endpoints
            limit = (
                app.config.get("RATE_LIMIT_HEAVY", 60)
                if is_heavy
                else app.config.get("RATE_LIMIT_DEFAULT", 180)
            )
            bucket_key = f"{'heavy' if is_heavy else 'std'}:{_client_ip()}"
            allowed, retry_after = limiter.allow(bucket_key, limit)
            if not allowed:
                resp = jsonify({
                    "error": "Rate limit exceeded. Please wait before retrying.",
                    "retry_after": retry_after,
                })
                resp.status_code = 429
                resp.headers["Retry-After"] = str(retry_after)
                return resp
        return None

    @app.after_request
    def _apply_security_headers(response):
        disp = response.headers.get("Content-Disposition", "")
        if disp.lower().startswith("attachment"):
            response.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
        else:
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "script-src 'self'; "
                "style-src 'self'; "
                "img-src 'self' data:; "
                "font-src 'self'; "
                "connect-src 'self'; "
                "object-src 'none'; "
                "base-uri 'self'; "
                "frame-ancestors 'none'; "
                "form-action 'self'"
            )

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "geolocation=(), microphone=(), camera=(), payment=(), usb=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        response.headers["X-DNS-Prefetch-Control"] = "off"
        response.headers["X-Download-Options"] = "noopen"

        if request.path == "/" or request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"

        if app.config.get("HSTS_ENABLED", False) or request.is_secure:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        return response

    @app.errorhandler(413)
    def _handle_payload_too_large(_err):
        max_bytes = app.config.get("MAX_CONTENT_LENGTH", 2 * 1024 * 1024)
        return jsonify({
            "error": f"Payload exceeds maximum allowed size ({max_bytes} bytes)"
        }), 413

    @app.errorhandler(HTTPException)
    def _handle_http_error(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": err.description}), err.code
        return err

    @app.errorhandler(Exception)
    def _handle_unexpected_error(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error"}), 500
        return "Internal server error", 500


def require_json():
    """Parse a JSON object body or raise ``UnsupportedMediaError`` / ``ValidationError``."""
    if not request.is_json:
        raise UnsupportedMediaError("Expected application/json request body")
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ValidationError("Request body must be a JSON object")
    return data


def require_str(data, field, *, required=True, allow_empty=False, max_len=512_000, allow_nul=False):
    """Validate and return a bounded string field from ``data``."""
    if field not in data or data[field] is None:
        if required:
            raise ValidationError(f"Missing required field '{field}'")
        return None
    value = data[field]
    if not isinstance(value, str):
        raise ValidationError(f"Field '{field}' must be a string")
    if not allow_nul and "\x00" in value:
        raise ValidationError(f"Field '{field}' contains invalid null byte")
    if not allow_empty and value == "":
        raise ValidationError(f"Field '{field}' must not be empty")
    if len(value) > max_len:
        raise ValidationError(f"Field '{field}' exceeds max length ({max_len})")
    return value


def optional_int(data, field, default, *, min_val, max_val):
    """Validate an integer field (rejecting booleans) within inclusive bounds."""
    if field not in data or data[field] is None:
        return default
    value = data[field]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"Field '{field}' must be an integer")
    if not (min_val <= value <= max_val):
        raise ValidationError(
            f"Field '{field}' must be between {min_val} and {max_val}"
        )
    return value


def optional_bool(data, field, default):
    """Validate a boolean field."""
    if field not in data or data[field] is None:
        return default
    value = data[field]
    if not isinstance(value, bool):
        raise ValidationError(f"Field '{field}' must be a boolean")
    return value


def optional_float(data, field, default, *, min_val, max_val):
    """Validate a finite numeric field (rejecting booleans, NaN, and Inf)."""
    if field not in data or data[field] is None:
        return default
    value = data[field]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"Field '{field}' must be a number")
    num = float(value)
    if not math.isfinite(num) or not (min_val <= num <= max_val):
        raise ValidationError(
            f"Field '{field}' must be a finite number between {min_val} and {max_val}"
        )
    return num


def parse_form_bool(raw, default=False):
    """Parse a boolean checkbox/form value safely."""
    if raw is None:
        return default
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def parse_form_str(raw, field, *, max_len=4096, allow_nul=False):
    """Validate and bound an optional string from multipart form fields."""
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValidationError(f"Field '{field}' must be a string")
    if not allow_nul and "\x00" in raw:
        raise ValidationError(f"Field '{field}' contains invalid null byte")
    if len(raw) > max_len:
        raise ValidationError(f"Field '{field}' exceeds max length ({max_len})")
    return raw


def parse_form_int(raw, field, default, *, min_val, max_val):
    """Parse and bound an integer from multipart form fields."""
    if raw is None or str(raw).strip() == "":
        return default
    try:
        value = int(str(raw).strip())
    except ValueError as exc:
        raise ValidationError(f"Field '{field}' must be an integer") from exc
    if not (min_val <= value <= max_val):
        raise ValidationError(
            f"Field '{field}' must be between {min_val} and {max_val}"
        )
    return value
