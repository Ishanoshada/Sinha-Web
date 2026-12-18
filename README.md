# Sinha Web

A web-hardened Flask web application and REST API for **Sinha (`v1.2.0`)** - a zero-dependency cryptographic and encoding toolkit built around a 512-bit wide-trail SPN (`SinhaPerm`), sponge XOF, RSA-OAEP / RSA-PSS (`sinha.rsa`), and Sinhala-JWT (`sinha.jwt`), encoding keys, ciphertexts, hashes, signatures, MAC tags, and JWTs in a **64-letter Sinhala alphabet**.

- **Live Web App & API:** [https://sinha.ishanoshada.com/](https://sinha.ishanoshada.com/)
- **Core Package Repository:** [github.com/ishanoshada/Sinha](https://github.com/ishanoshada/Sinha)
- **Language Packages:** [PyPI](https://pypi.org/project/Sinha/) | [npm](https://www.npmjs.com/package/@ishanoshada/sinha) | [Go](https://pkg.go.dev/github.com/Ishanoshada/Sinha-GoLang) | [crates.io](https://crates.io/crates/sinha)
- **Language Repositories:** [Python](https://github.com/Ishanoshada/Sinha) | [Node.js](https://github.com/Ishanoshada/Sinha-Node) | [Go](https://github.com/Ishanoshada/Sinha-GoLang) | [Rust](https://github.com/Ishanoshada/Sinha-Rust)
- **Author:** [github.com/ishanoshada](https://github.com/ishanoshada)

> **Security & Research Notice:** `sinha` is an experimental cryptographic toolkit that has not received independent third-party cryptanalysis. Server processing is strictly stateless (keys, passwords, files, and plaintexts are processed in memory only and never persisted or logged). For interactive web responsiveness, Password/Dual modes default to reduced ROMix KDF cost (`logn <= 14`); prefer **Key Mode** (256-bit Sinhala key) for instant full-strength keys.

---

## Table of Contents

1. [Web UI Tabs & Capabilities](#web-ui-tabs--capabilities)
2. [Package Quick Start](#package-quick-start)
3. [Project Structure](#project-structure)
4. [Web Security Architecture](#web-security-architecture)
5. [Environment Configuration](#environment-configuration)
6. [Local Installation & Running](#local-installation--running)
7. [Vercel Serverless Deployment](#vercel-serverless-deployment)
8. [REST API Reference (`https://sinha.ishanoshada.com/`)](#rest-api-reference-httpssinhaishanoshadacom)
9. [Testing](#testing)

---

## Web UI Tabs & Capabilities

The single-page interface (`templates/index.html` + `static/app.js` + `static/style.css`) exposes ten tabs plus the API Docs modal:

1. **Encrypt / Decrypt**
   - Supports **Key** (256-bit 44-letter Sinhala key), **Password** (memory-hard ROMix KDF), and **Dual (Password + Key)** modes.
   - Displays 128-bit AEAD tag authentication and Padme length-bucketed Sinhala ciphertext, with one-click key/passphrase generation and "Send to Decrypt".
2. **RSA Public-Key**
   - Generates Sinhala-letter RSA keypairs (`SPUB1` / `SPRV1`), optionally sealed (`SKS1`) via `scrypt` (N=2^17 default) or `sinha` ROMix, plus 16-letter public-key fingerprints (`key_fingerprint`).
   - Hybrid **RSA-OAEP + Sinha AEAD (`SINHA-PK1`)** encryption/decryption (`encrypt_pk`, `decrypt_pk`) and **RSA-PSS** digital signatures (`sign`, `verify`).
3. **JWT (Sinhala-JWT)**
   - Mint signed (`SJWT`), AEAD-encrypted (`SJWE`), or nested tokens with `SMAC144`/`SMAC240`, `sinhala` or HTTP-safe `b64` encoding, `kid`, context-derived subkeys (`SinhaKey.derive`), and standard claims (`exp`, `iss`, `sub`, `aud`, `jti`).
   - Verify/decode tokens (with single key or `KeyRing`), inspect unverified headers/claims, and recode `sinhala` <-> `b64` without any key.
4. **File Vault**
   - In-memory file encryption (`<filename>.sinha.txt` download) and authenticated decryption (verifies 128-bit AEAD tag and restores raw bytes).
   - Dedicated **Generate Key** buttons on both Encrypt File and Decrypt File cards.
5. **Keys & Password**
   - Generate 256-bit Sinhala keys (`generate_key`), pronounceable passphrases (`generate_passphrase`), and analyze heuristic password entropy and offline/online crack times (`estimate_entropy`, `crack_time`).
6. **Hash & MAC**
   - Compute NFC-normalized sponge hashes (`sinha_hash`, 43 Sinhala letters / 258 bits) and 8-letter fingerprints (`fingerprint`) for text or uploaded files.
   - **Send to Verify Hash** button + constant-time **Verify Hash (Text + Hash)** form (`/api/hash-verify`, supporting grouped or ungrouped hashes).
   - Compute and verify 22-letter (132-bit) keyed MACs (`sinha_mac`, `mac_verify`).
7. **Roll & GF(2^6) Check**
   - 61-bit universal polynomial rolling hash (`SinhaRoll.hash`), Fibonacci bucket mapping (`SinhaRoll.bucket`), and Rabin-Karp substring search (`SinhaRoll.find_all`).
   - `GF(2^6)` single-symbol error-correcting / double-error-detecting Sinhala letter codes (`with_check`, `verify_check`, `correct_check`).
8. **Docs: Encrypt & Decrypt**
   - Mathematical formulas, Padme bucketing rules, duplex sponge AEAD wrap, wire format (`salt || nonce || C || T`), and module mapping (`sinha.cipher`, `sinha.kdf`, `sinha.rsa`, `sinha.jwt`).
9. **Docs: Hash & Math**
   - Finite-field arithmetic (`GF(2^8)` `0x11D`, `GF(2^6)` `0x43`), S-box & Cauchy MDS matrix, `SinhaPerm` 12-round SPN, sponge domain table (`4..20`), `SinhaHash`, `SinhaRoll`, and `SinhaCheck`.
10. **Packages**
    - Short install commands and quick-start usage snippets for **Python (PyPI)**, **Node.js (npm)**, **Go (`Sinha-GoLang`)**, and **Rust (`sinha`)** with registry and source links.
- **API Docs (modal above footer)**
  - Interactive-ready reference for calling `https://sinha.ishanoshada.com/` with `curl`, Python `requests`, and `multipart/form-data`.

---

## Package Quick Start

All four packages share the same wire format and interoperate.

| Language | Package | Install | Source |
| :--- | :--- | :--- | :--- |
| Python | [PyPI: Sinha](https://pypi.org/project/Sinha/) | `pip install Sinha` | [Sinha](https://github.com/Ishanoshada/Sinha) |
| Node.js | [npm: @ishanoshada/sinha](https://www.npmjs.com/package/@ishanoshada/sinha) | `npm install @ishanoshada/sinha` | [Sinha-Node](https://github.com/Ishanoshada/Sinha-Node) |
| Go | [pkg.go.dev: Sinha-GoLang](https://pkg.go.dev/github.com/Ishanoshada/Sinha-GoLang) | `go get github.com/Ishanoshada/Sinha-GoLang` | [Sinha-GoLang](https://github.com/Ishanoshada/Sinha-GoLang) |
| Rust | [crates.io: sinha](https://crates.io/crates/sinha) | `cargo add sinha` | [Sinha-Rust](https://github.com/Ishanoshada/Sinha-Rust) |

**Python**
```python
from sinha import generate_key, encrypt, decrypt

key = generate_key()
token = encrypt("Hello, Sinha!", key=key)
print(decrypt(token, key=key))
```

**Node.js**
```js
import { generateKey, encrypt, decrypt } from "@ishanoshada/sinha";

const key = generateKey();
const token = encrypt("Hello, Sinha!", { key });
console.log(decrypt(token, { key }));
```

**Go**
```go
import sinha "github.com/Ishanoshada/Sinha-GoLang"

key, _ := sinha.GenerateKey(11)
token, _ := sinha.Encrypt("Hello, Sinha!", sinha.Config{Key: &key})
plain, _ := sinha.DecryptString(token, sinha.Config{Key: &key})
```

**Rust**
```rust
use sinha::{cipher::SinhaCipher, encoding::generate_key};

let key = generate_key(8);
let cipher = SinhaCipher::new(None).with_key(&key);
let token = cipher.encrypt(b"Hello, Sinha!", 8).unwrap();
println!("{}", cipher.decrypt_str(&token).unwrap());
```

---

## Project Structure

```text
sinha-web/
├── app.py                  # Flask application factory, API routes, and local runner
├── security.py             # CSRF, Origin/Host checks, RateLimiter, headers, validators
├── vercel.json             # Vercel rewrites (/(.*) -> /api/index) and maxDuration: 30
├── requirements.txt        # Flask and sinha dependencies
├── .gitignore
├── api/
│   └── index.py            # Vercel WSGI entrypoint exporting Flask `app`
├── templates/
│   └── index.html          # CSP-compliant single-page UI (zero inline JS/CSS)
├── static/
│   ├── app.js              # Strict-mode fetch client with CSRF headers and secret wipe
│   └── style.css           # Light/dark responsive styling
└── tests/
    └── test_app.py         # Functional and web-security pytest suite
```

---

## Web Security Architecture

Security controls are implemented in `security.py`, `app.py`, `templates/index.html`, and `static/app.js`:

### Server-Side Controls
- **CSRF Protection:** Per-session token (`secrets.token_urlsafe(32)`) stored in signed `HttpOnly`, `SameSite=Strict` cookies and verified in constant time (`hmac.compare_digest` on UTF-8 bytes) via `X-CSRF-Token` header or multipart `csrf_token`. JSON-body CSRF fallback is intentionally disabled so cross-site simple requests cannot bypass custom-header preflight checks.
- **Cross-Site & Host Header Guards:** Rejects `Sec-Fetch-Site: cross-site`, `"null"` / cross-origin `Origin` headers, and cross-origin `Referer` headers (`403`). Rejects malformed `Host` headers and enforces optional `SINHA_TRUSTED_HOSTS` / `SINHA_TRUSTED_ORIGINS` allowlists (`400`).
- **Strict Content-Type Enforcement:** All JSON `POST` endpoints require `application/json` (`415 Unsupported Media Type` otherwise) and valid JSON objects (`400` otherwise).
- **Security Response Headers (`after_request`):**
  - `Content-Security-Policy`: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`
  - **Sandboxed File Downloads:** Attachment responses (`Content-Disposition: attachment`) override CSP with `sandbox; default-src 'none'` so decrypted HTML/SVG payloads cannot execute scripts in the app origin.
  - `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy: geolocation=(), microphone=(), camera=(), payment=(), usb=()`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`, `Cross-Origin-Resource-Policy: same-origin`, `X-Permitted-Cross-Domain-Policies: none`, `X-DNS-Prefetch-Control: off`, `X-Download-Options: noopen`.
  - `Cache-Control: no-store, max-age=0` and `Pragma: no-cache` on `/` and `/api/*`.
  - `Strict-Transport-Security: max-age=31536000; includeSubDomains` when `SINHA_HSTS=1` or over HTTPS.
- **Rate Limiting & DoS Bounds:**
  - Thread-safe sliding-window per-IP `RateLimiter` (capped at `max_keys=10000` to prevent IP-flood OOM) with separate buckets for standard endpoints (`180/min` default) and heavy KDF/cipher/RSA endpoints (`60/min` default: `/api/encrypt`, `/api/decrypt`, `/api/encrypt-file`, `/api/decrypt-file`, `/api/kdf/derive`, `/api/rsa/keygen`, `/api/rsa/decrypt`, `/api/rsa/sign`).
  - `MAX_CONTENT_LENGTH` bounded to `2 MiB` (`2097152` bytes) by default (`413` JSON error).
  - Server-side KDF & RSA ceilings (`SINHA_MAX_LOGN=14`, `SINHA_MAX_PASSES=2`, `SINHA_MAX_RSA_BITS=2048`, `SINHA_MAX_SCRYPT_LOGN=18`) plus pre-allocation `SKS1` header checks to protect against CPU/RAM exhaustion.
- **Input & Filename Hardening:** Rejects `bool` masquerading as `int`, rejects `NaN`/`Inf` floats, rejects NUL bytes (`\x00`), bounds string lengths, and sanitizes uploaded/downloaded filenames (`sanitize_download_name` stripping paths, quotes, CR/LF, semicolons, and leading dots).

### Client-Side Controls
- `"use strict";` mode, zero `innerHTML`/`eval` DOM sinks (only `.textContent` and `.value`).
- `<meta name="referrer" content="no-referrer">`, `method="post"`, `autocomplete="off"`, `spellcheck="false"`, `autocapitalize="off"` on secret inputs, and no `name=` attributes on non-multipart secret inputs so secrets can never leak into URL query parameters.
- **Wipe Secrets** header button clears all keys, passwords, plaintexts, ciphertexts, and outputs from the DOM.
- Client-side filename sanitization (`sanitizeClientFilename`), `rel="noopener noreferrer"` on links, and `try/finally` object URL cleanup on file downloads.

---

## Environment Configuration

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SINHA_WEB_SECRET_KEY` | Random 32 bytes | Flask session signing key (set a fixed 64-hex secret in production) |
| `SINHA_BASE_URL` | `https://sinha.ishanoshada.com` | Public base URL displayed in `/api/info`, `/api/docs`, and **API Docs** |
| `SINHA_COOKIE_SECURE` | `0` | Set `1` over HTTPS (`Secure` flag + `__Host-sinha_session` cookie name) |
| `SINHA_HSTS` | `0` | Set `1` to send `Strict-Transport-Security` header |
| `SINHA_MAX_CONTENT_LENGTH` | `2097152` | Max upload / JSON payload size in bytes (`2 MiB`) |
| `SINHA_MAX_LOGN` | `14` | Max ROMix `logn` allowed on Password/Dual/KDF endpoints |
| `SINHA_MAX_PASSES` | `2` | Max ROMix passes allowed |
| `SINHA_MAX_RSA_BITS` | `2048` | Max RSA modulus bit-length allowed on `/api/rsa/keygen` |
| `SINHA_MAX_SCRYPT_LOGN` | `18` | Max `scrypt` `logn` allowed when sealing or opening `SKS1` RSA keys |
| `SINHA_ALLOW_HIGH_COST` | `0` | Set `1` to allow up to `logn=22, passes=8`, `4096`-bit RSA, `scrypt_logn=22` |
| `SINHA_RATE_LIMIT_DEFAULT` | `180` | Max standard `/api/*` requests per 60s per IP |
| `SINHA_RATE_LIMIT_HEAVY` | `60` | Max heavy cipher/KDF requests per 60s per IP |
| `SINHA_TRUST_PROXIES` | `0` (`1` on Vercel) | Number of trusted reverse proxies for `ProxyFix` |
| `SINHA_TRUSTED_HOSTS` | *(empty)* | Comma-separated Host header allowlist |
| `SINHA_TRUSTED_ORIGINS` | *(empty)* | Comma-separated Origin allowlist |
| `SINHA_HOST` | `127.0.0.1` | Bind host for `python app.py` |
| `SINHA_PORT` | `5000` | Bind port for `python app.py` |

---

## Local Installation & Running

```shell
git clone https://github.com/ishanoshada/Sinha.git
cd sinha-web
pip install -r requirements.txt
python app.py
```

If `sinha` is checked out as a sibling folder (`../sinha`) without being pip-installed, `app.py` automatically falls back to adding `../sinha` to `sys.path`.

For production WSGI serving:

```shell
waitress-serve --host=127.0.0.1 --port=5000 app:app
```

---

## Vercel Serverless Deployment

`vercel.json` routes all requests through `api/index.py` with a 30-second max function duration:

```json
{
  "rewrites": [
    { "source": "/(.*)", "destination": "/api/index" }
  ],
  "functions": {
    "api/index.py": { "maxDuration": 30 }
  }
}
```

In Vercel Project Settings -> Environment Variables, configure:
- `SINHA_WEB_SECRET_KEY`: strong random secret (required so CSRF session cookies remain valid across serverless instances)
- `SINHA_COOKIE_SECURE`: `1`
- `SINHA_HSTS`: `1`

---

## REST API Reference (`https://sinha.ishanoshada.com/`)

### 1. Session & CSRF Flow

All `POST` requests require a session cookie and `X-CSRF-Token` header:

```shell
# Step 1: Obtain session cookie and CSRF token
curl -s -c cookies.txt https://sinha.ishanoshada.com/api/csrf-token
# -> {"csrf_token":"<TOKEN>"}

# Step 2: Call any POST JSON endpoint
curl -s -b cookies.txt -X POST https://sinha.ishanoshada.com/api/keygen \
  -H "Content-Type: application/json" \
  -H "X-CSRF-Token: <TOKEN>" \
  -d '{"group": 11}'
```

Python `requests` example:

```python
import requests

BASE = "https://sinha.ishanoshada.com"
s = requests.Session()
csrf = s.get(f"{BASE}/api/csrf-token").json()["csrf_token"]
headers = {"X-CSRF-Token": csrf}

key = s.post(f"{BASE}/api/keygen", json={"group": 11}, headers=headers).json()["key"]
enc = s.post(
    f"{BASE}/api/encrypt",
    json={"mode": "key", "key": key, "plaintext": "ආයුබෝවන්, Hello!"},
    headers=headers,
).json()
dec = s.post(
    f"{BASE}/api/decrypt",
    json={"mode": "key", "key": key, "ciphertext": enc["ciphertext"]},
    headers=headers,
).json()
print(dec["plaintext"])
```

Multipart file upload example:

```shell
curl -b cookies.txt -X POST https://sinha.ishanoshada.com/api/encrypt-file \
  -H "X-CSRF-Token: <TOKEN>" \
  -F "file=@secret.bin" \
  -F "mode=key" \
  -F "key=<44-LETTER-KEY>" \
  -o secret.bin.sinha.txt
```

### 2. All Endpoints

#### Metadata & Discovery
| Method & Path | Purpose | Response |
| :--- | :--- | :--- |
| `GET /health` | Service health check | `{"status":"ok","package":"sinha","version":"..."}` |
| `GET /api/info` | Package constants, 64-letter `ALPHABET`, server limits | JSON metadata object |
| `GET /api/docs` | Machine-readable endpoint catalog | `{"base_url":...,"csrf":...,"endpoints":[...]}` |
| `GET /api/csrf-token` | Issue per-session CSRF token | `{"csrf_token":"..."}` |

#### Keys & Passwords
| Method & Path | `sinha` Function | Request JSON | Response JSON |
| :--- | :--- | :--- | :--- |
| `POST /api/keygen` | `generate_key` | `{"group": 11}` | `{"key","bits":256,"letters":44}` |
| `POST /api/passphrase` | `generate_passphrase` | `{"bits": 128, "per_word": 3}` | `{"passphrase","target_bits","estimated_bits"}` |
| `POST /api/password/check` | `estimate_entropy`, `crack_time` | `{"password": "..."}` | `{"entropy_bits","min_bits","meets_minimum","crack_time_offline","crack_time_online"}` |
| `POST /api/password/crack-time` | `crack_time` | `{"bits": 128, "guesses_per_sec": 1e10}` | `{"bits","guesses_per_sec","crack_time"}` |

#### Authenticated Encryption & Files
| Method & Path | `sinha` Function | Request | Response |
| :--- | :--- | :--- | :--- |
| `POST /api/encrypt` | `encrypt` | JSON `{mode, plaintext, key, password, group, logn, passes, unsafe_low_cost, allow_weak}` | `{"ciphertext","mode","logn","passes","unsafe_low_cost"}` |
| `POST /api/decrypt` | `decrypt` | JSON `{mode, ciphertext, key, password, logn, passes, unsafe_low_cost}` | `{"plaintext","mode"}` |
| `POST /api/encrypt-file` | `encrypt(bytes)` | Multipart `file`, `mode`, `key`, `password`, `group`, `logn`, `passes`, `unsafe_low_cost`, `allow_weak` | Attachment `<name>.sinha.txt` |
| `POST /api/decrypt-file` | `decrypt(bytes)` | Multipart `file`, `mode`, `key`, `password`, `logn`, `passes`, `unsafe_low_cost` | Attachment raw decrypted bytes |

#### Hashing, Verification, Fingerprint & MAC
| Method & Path | `sinha` Function | Request | Response JSON |
| :--- | :--- | :--- | :--- |
| `POST /api/hash` | `sinha_hash` | JSON `{"text","letters":43,"group":8,"normalize":true}` | `{"hash","fingerprint","letters"}` |
| `POST /api/hash-verify` | `sinha_hash` + `hmac.compare_digest` | JSON `{"text","hash","letters":43,"group":8,"normalize":true}` | `{"valid","computed","letters"}` |
| `POST /api/hash-file` | `sinha_hash(bytes)` | Multipart `file`, `letters`, `group` | `{"filename","size","hash","fingerprint"}` |
| `POST /api/fingerprint` | `fingerprint` | JSON `{"text","letters":8}` | `{"fingerprint","letters"}` |
| `POST /api/mac` | `sinha_mac` | JSON `{"key","text","letters":22}` | `{"mac","letters"}` |
| `POST /api/mac-verify` | `mac_verify` | JSON `{"key","text","tag","letters":22}` | `{"valid"}` |

#### Rolling Hash, Error Correction, KDF & XOF
| Method & Path | `sinha` Function | Request JSON | Response JSON |
| :--- | :--- | :--- | :--- |
| `POST /api/roll/hash` | `SinhaRoll.hash` | `{"seed":"demo","text","buckets":1024}` | `{"hash","bucket","buckets"}` |
| `POST /api/roll/bucket` | `SinhaRoll.bucket` | `{"seed":"demo","text","buckets":1024}` | `{"bucket","buckets","hash"}` |
| `POST /api/roll/find` | `SinhaRoll.find_all` | `{"seed":"demo","text","pattern"}` | `{"positions","count"}` |
| `POST /api/check/letters` | `check_letters` | `{"text"}` | `{"check"}` |
| `POST /api/check/encode` | `with_check` | `{"text"}` | `{"encoded","check"}` |
| `POST /api/check/verify` | `verify_check` | `{"text"}` | `{"valid"}` |
| `POST /api/check/correct` | `correct_check` | `{"text"}` | `{"corrected","status"}` |
| `POST /api/kdf/derive` | `derive_key` | `{"password","salt","logn":10,"passes":1}` | `{"key_hex","key_letters","logn","passes"}` |
| `POST /api/xof` | `xof` | `{"data","outlen":32,"domain":8}` | `{"hex","letters","outlen","domain"}` |

#### RSA Public-Key (`sinha.rsa`)
| Method & Path | `sinha` Function | Request JSON | Response JSON |
| :--- | :--- | :--- | :--- |
| `POST /api/rsa/keygen` | `generate_keypair`, `export_public`, `export_private` | `{"bits":2048,"password":null,"group":8,"kdf":"auto","scrypt_logn":17,"unsafe_small":false,"allow_weak":false}` | `{"public_key","private_key","fingerprint","bits","sealed","kdf"}` |
| `POST /api/rsa/fingerprint` | `key_fingerprint` | `{"public_key","letters":16,"group":4}` | `{"fingerprint","bits","letters"}` |
| `POST /api/rsa/encrypt` | `encrypt_pk` | `{"public_key","plaintext","group":8}` | `{"ciphertext","bits"}` |
| `POST /api/rsa/decrypt` | `decrypt_pk` | `{"private_key","ciphertext","password":null,"kdf":"auto"}` | `{"plaintext"}` |
| `POST /api/rsa/sign` | `sign` | `{"private_key","message","password":null,"group":8,"kdf":"auto"}` | `{"signature","bits"}` |
| `POST /api/rsa/verify` | `verify` | `{"public_key","message","signature"}` | `{"valid","bits"}` |

#### Sinhala-JWT (`sinha.jwt`)
| Method & Path | `sinha.jwt` Function | Request JSON | Response JSON |
| :--- | :--- | :--- | :--- |
| `POST /api/jwt/keygen` | `SinhaKey.generate` | `{"kid":null,"group":11}` | `{"key","kid","fingerprint","key_id"}` |
| `POST /api/jwt/derive` | `SinhaKey.derive` | `{"key","context","kid":null,"group":11}` | `{"key","kid","fingerprint","key_id"}` |
| `POST /api/jwt/encode` | `jwt.encode` | `{"claims":{...},"key","mode":"sign\|encrypt\|nested","encoding":"sinhala\|b64","alg":"SMAC144","expires_in":"15m","issuer":null,"audience":null,"subject":null,"jti":true}` | `{"token","mode","encoding","alg","kid","fingerprint"}` |
| `POST /api/jwt/decode` | `jwt.decode_complete` | `{"token","key","keys":null,"encryption_key":null,"context":null,"issuer":null,"audience":null,"subject":null,"require_exp":true,"leeway":0}` | `{"valid","kind","header","claims","inner_header","key_id"}` |
| `POST /api/jwt/inspect` | `jwt.inspect_unverified` | `{"token"}` | `{"kind","encoding","header","claims","verified":false}` |
| `POST /api/jwt/recode` | `jwt.recode` | `{"token","encoding":"b64\|sinhala"}` | `{"token","encoding"}` |

### 3. Error Codes
- `400 Bad Request`: Validation error, weak password, KDF cost out of range, tamper/auth tag failure, or wrong key/password.
- `403 Forbidden`: Missing/invalid CSRF token, `"null"`/`cross-site` Origin, or `Sec-Fetch-Site: cross-site`.
- `413 Payload Too Large`: Request exceeds `MAX_CONTENT_LENGTH`.
- `415 Unsupported Media Type`: JSON endpoint called without `application/json`.
- `429 Too Many Requests`: Rate limit exceeded (see `Retry-After` response header).
- `500 Internal Server Error`: Generic safe error without stack-trace leakage.

---

## Testing

```shell
python -m pytest tests/test_app.py -v
```

Covers security headers, CSP, sandboxed file-download CSP, HSTS, CSRF enforcement, cross-origin/Host/415/NUL-byte defenses, bounded rate limiting, payload/KDF DoS caps, Key/Password/Dual encrypt-decrypt roundtrips, file vault sanitization, hash/MAC/rolling-hash/GF(2^6) check/KDF/XOF endpoints, UI documentation tabs, and `vercel.json` / `api/index.py`.

---


## Companion projects

`sinha` ships in three languages against the same wire format. Pick whichever
fits your stack; they interoperate.

| Project | CLI install | Library install | Source |
|---|---|---|---|
| **Rust** (this crate) | `cargo install sinha` | `cargo add sinha` | <https://github.com/Ishanoshada/Sinha-Rust> |
| **Python** | `pip install Sinha` | `pip install Sinha` | <https://github.com/Ishanoshada/Sinha> |
| **Web** | — | — | <https://github.com/Ishanoshada/Sinha-Web> |

- **Rust on crates.io:** <https://crates.io/crates/sinha>
- **Python on PyPI:** <https://pypi.org/project/Sinha/>

Interop is the whole point of the KATs: a token minted by the Python package
verifies with this Rust crate, and vice versa (modulo the [known
differences](#known-differences-from-the-python-package)). The web build
targets the same wire format via WebAssembly, so it consumes and produces
identical tokens in the browser.

## Open Cryptanalysis Challenge

Think you can crack `SinhaPerm`, forge a 128-bit AEAD / MAC tag, or collide `sinha_hash` faster than brute force? Try the attack walkthrough in `../sinha/crack-try/crack_attempt_demo.py` and email any working PoC or cryptanalytic write-up to **[ishan.kodithuwakku.official@gmail.com](mailto:ishan.kodithuwakku.official@gmail.com)**.


![Views](https://dynamic-repo-badges.vercel.app/svg/count/7/Repository%20Views/sinha)

