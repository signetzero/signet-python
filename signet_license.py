"""Licensing for Python apps: CLI and AI tools, desktop apps, servers.

Activate a key, check it offline whenever you like, re-check it in the background,
free the seat, and find updates. Implements the client spec (<server>/kit/spec.md)
exactly; tests/test_python_sdk.py runs every kit test vector.

One file, standard library only: copy it into your app or install it. Tokens are
verified with the `cryptography` package when it is installed (faster), and with a
built-in Ed25519 check written to RFC 8032 otherwise. Python 3.9+.

Copyright (c) 2026 Signet. MIT License: https://opensource.org/license/mit
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Tuple

try:
    from cryptography.exceptions import InvalidSignature as _InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as _Ed25519PublicKey
except ImportError:  # the built-in check below is used instead
    _Ed25519PublicKey = None

__version__ = "1.0.1"
__all__ = ["LicenseClient", "LicenseError", "Instance", "LicenseStatus", "TokenResult", "FileStorage",
           "MemoryStorage", "verify_token", "compare_versions"]

DAY = 86400
RETRY = 6 * 3600  # after a failed re-check
# The only two 404 answers that mean "not licensed here" (spec, Re-checking).
DROPPING = ("Instance not activated", "Unknown license key for this product")

Http = Callable[[str, str, Optional[str], float, Dict[str, str]], Tuple[Optional[int], str]]


class LicenseError(Exception):
    """A refusal from the server. `detail` is a sentence written for the user: show it as is.
    `status` is the HTTP status, or None when the server couldn't be reached."""

    def __init__(self, status: Optional[int], detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


# --- Ed25519 (RFC 8032, section 6, verification only) -------------------------------------
_P = 2 ** 255 - 19
_Q = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _add(a, b):
    x = (a[1] - a[0]) * (b[1] - b[0]) % _P
    y = (a[1] + a[0]) * (b[1] + b[0]) % _P
    c = 2 * a[3] * b[3] * _D % _P
    d = 2 * a[2] * b[2] % _P
    e, f, g, h = y - x, d - c, d + c, y + x
    return e * f % _P, g * h % _P, f * g % _P, e * h % _P


def _mul(s, pt):
    out = (0, 1, 1, 0)
    while s:
        if s & 1:
            out = _add(out, pt)
        pt = _add(pt, pt)
        s >>= 1
    return out


def _x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P:
        return None
    return _P - x if (x & 1) != sign else x


def _point(b: bytes):
    y = int.from_bytes(b, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


_GY = 4 * pow(5, _P - 2, _P) % _P
_G = (_x(_GY, 0), _GY, 1, _x(_GY, 0) * _GY % _P)


def _rfc8032_verify(public: bytes, msg: bytes, sig: bytes) -> bool:
    a, r = _point(public), _point(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if a is None or r is None or s >= _Q:  # S must be canonical: no malleable signatures
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + public + msg).digest(), "little") % _Q
    left, right = _mul(s, _G), _add(r, _mul(h, a))
    return (left[0] * right[2] - right[0] * left[2]) % _P == 0 and \
        (left[1] * right[2] - right[1] * left[2]) % _P == 0


def _signature_ok(public: bytes, msg: bytes, sig: bytes) -> bool:
    if _Ed25519PublicKey is None:
        return _rfc8032_verify(public, msg, sig)
    try:
        _Ed25519PublicKey.from_public_bytes(public).verify(sig, msg)
        return True
    except (_InvalidSignature, ValueError):
        return False


# --- tokens -------------------------------------------------------------------------------
@dataclass(frozen=True)
class TokenResult:
    """`reason` names the step that failed: malformed, algorithm, signature, expired, product
    or instance. `in_grace`: past expires_at but before exp, so show a renewal notice."""

    valid: bool
    claims: Optional[Dict[str, Any]] = None
    in_grace: bool = False
    reason: Optional[str] = None


def _key(hex_key: str) -> bytes:
    """The 32-byte Ed25519 key from its 64 hex characters. A wrong key is a setup error."""
    if not isinstance(hex_key, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", hex_key):
        raise ValueError("The public key is 64 hex characters (raw Ed25519)")
    return bytes.fromhex(hex_key)


def _b64url(part: str) -> Optional[bytes]:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", part):
        return None
    try:
        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except ValueError:
        return None


def _json(part: str) -> Any:
    raw = _b64url(part)
    try:
        return None if raw is None else json.loads(raw)
    except ValueError:
        return None


def verify_token(token: str, public_key: str, product: str, instance: str,
                 now: Optional[float] = None) -> TokenResult:
    """Check a license token in the order the spec gives. `public_key` is 64 hex characters."""
    key = _key(public_key)

    def fail(reason: str) -> TokenResult:
        return TokenResult(False, reason=reason)

    # 1. Three parts, or reject.
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 3:
        return fail("malformed")
    head, body, sig = parts

    # 2. Only EdDSA: never "none" or HMAC (the algorithm-confusion attack).
    header = _json(head)
    if not isinstance(header, dict):
        return fail("malformed")
    if header.get("alg") != "EdDSA":
        return fail("algorithm")

    # 3. The signature over the bytes as received, never re-encoded JSON.
    s = _b64url(sig)
    if s is None or len(s) != 64 or not _signature_ok(key, f"{head}.{body}".encode("utf-8"), s):
        return fail("signature")
    claims = _json(body)
    if not isinstance(claims, dict):
        return fail("malformed")

    # 4. exp absent = lifetime; exp passed = the license is over.
    t = time.time() if now is None else now
    exp = claims.get("exp")
    if isinstance(exp, (int, float)) and not isinstance(exp, bool) and t >= exp:
        return fail("expired")

    # 5. Signed for this product and this site or machine.
    if claims.get("product") != product:
        return fail("product")
    if claims.get("instance") != instance:
        return fail("instance")

    expires_at = claims.get("expires_at")
    return TokenResult(True, claims, in_grace=isinstance(expires_at, (int, float)) and t > expires_at)


# --- what is licensed -----------------------------------------------------------------------
def _host(d: str) -> str:
    """The server's own normalization, so the token's instance always equals ours."""
    d = d.strip().lower()
    for prefix in ("https://", "http://", "www."):
        if d.startswith(prefix):
            d = d[len(prefix):]
    return d.split("/")[0].split(":")[0]


@dataclass(frozen=True)
class Instance:
    """What is being licensed: a site (`domain`) or an installed copy (`machine`)."""

    type: str
    id: str
    label: Optional[str] = None

    def __post_init__(self):
        if self.type not in ("domain", "machine"):
            raise ValueError("Instance type is 'domain' or 'machine'")
        ident = _host(self.id) if self.type == "domain" else self.id.strip()
        if not ident:
            raise ValueError("Instance ID is empty")
        object.__setattr__(self, "id", ident)

    @classmethod
    def domain(cls, url_or_host: str, label: Optional[str] = None) -> "Instance":
        """A site, from its URL or host: https://www.Shop.example.com/x becomes shop.example.com.
        Pass the URL your app is configured with, never a request's Host header (the visitor
        controls it)."""
        return cls("domain", url_or_host, label)

    @classmethod
    def machine(cls, id_file, label: Optional[str] = None) -> "Instance":
        """An installed copy: a random ID created on first run and kept in `id_file`, sent as its
        SHA-256. No hostnames, MAC addresses or serials. Losing the file makes a new machine."""
        try:
            with open(id_file, encoding="utf-8") as f:
                seed = f.read().strip()
        except OSError:
            seed = ""
        if not seed:
            seed = secrets.token_hex(16)
            _write(os.fspath(id_file), seed)
        return cls("machine", hashlib.sha256(seed.encode()).hexdigest(), label)

    def to_dict(self) -> Dict[str, str]:
        return {"type": self.type, "id": self.id, **({"label": self.label} if self.label is not None else {})}


# --- where the license is kept --------------------------------------------------------------
def _write(path: str, data: str) -> None:
    """Write to a temp file beside the target (mode 600), then replace it in one step."""
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".signet-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class FileStorage:
    """The license as JSON in one file (mode 600, replaced in one step, so a reader never sees
    half a write). It holds the license key: keep it with the app's private data."""

    def __init__(self, path):
        self.path = os.fspath(path)

    def get(self) -> Optional[Dict[str, Any]]:
        try:
            with open(self.path, encoding="utf-8") as f:
                value = json.load(f)
        except (OSError, ValueError):
            return None
        return value if isinstance(value, dict) else None

    def set(self, value: Dict[str, Any]) -> None:
        _write(self.path, json.dumps(value, separators=(",", ":")))

    def clear(self) -> None:
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass


class MemoryStorage:
    """Keeps the license in memory only: for tests and one-off scripts. Any object with these
    three methods works as storage (a database row, a keychain entry)."""

    def __init__(self, value: Optional[Dict[str, Any]] = None):
        self.value = value

    def get(self) -> Optional[Dict[str, Any]]:
        return self.value

    def set(self, value: Dict[str, Any]) -> None:
        self.value = value

    def clear(self) -> None:
        self.value = None


# --- the client -----------------------------------------------------------------------------
@dataclass(frozen=True)
class LicenseStatus:
    """state: active, grace (still active: show a renewal notice), expired or none."""

    state: str
    claims: Optional[Dict[str, Any]] = None
    reason: Optional[str] = None


def compare_versions(a: str, b: str) -> int:
    """-1, 0 or 1. Numeric parts (1.10.0 > 1.9.2, 1.2 == 1.2.0), and a pre-release below its
    release (2.0.0-beta < 2.0.0). A leading v and build metadata (+...) are ignored."""
    def key(v: str):
        v = v.strip().lstrip("vV").split("+", 1)[0]
        main, _, pre = v.partition("-")
        nums = [int(x) if x.isdigit() else 0 for x in main.split(".")]
        while nums and nums[-1] == 0:
            nums.pop()
        return nums, not pre, [(0, int(p)) if p.isdigit() else (1, p) for p in re.split(r"(\d+)", pre) if p]

    ka, kb = key(a), key(b)
    return (ka > kb) - (ka < kb)


def _urllib(method: str, url: str, data: Optional[str], timeout: float,
            extra: Dict[str, str]) -> Tuple[Optional[int], str]:
    headers = {"Accept": "application/json", "User-Agent": f"signet-license-python/{__version__}", **extra}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=None if data is None else data.encode("utf-8"),
                                 headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read().decode("utf-8", "replace")
        finally:
            e.close()
    except (urllib.error.URLError, OSError, ValueError):
        return None, ""


class LicenseClient:
    def __init__(self, server_url: str, product: str, public_key: str, instance: Instance, storage,
                 *, http: Optional[Http] = None, timeout: float = 10):
        """
        server_url: your account's server URL from the console, e.g. https://api.example.com/t/acme
            (append /sandbox while developing).
        public_key: the live public key, 64 hex characters, written into your code. Never fetch it
            at runtime, and never read it from a file or setting the user can edit.
        storage: FileStorage, MemoryStorage, or any object with get(), set(dict) and clear().
        http: optional transport, (method, url, json_text_or_None, timeout, headers) -> (status or None
            on a network error, body text); headers is a dict to send as well, possibly empty. Defaults to urllib from the standard library.
        """
        u = urllib.parse.urlsplit(server_url)
        scheme = u.scheme.lower()
        local = (u.hostname or "") in ("localhost", "127.0.0.1", "::1")
        if scheme != "https" and not (scheme == "http" and local):
            raise ValueError("server_url must use https (http is allowed for localhost only)")
        _key(public_key)
        # Append to the URL as given: resolving against the host would lose /t/<account>.
        self._base = server_url.rstrip("/")
        self.product, self.instance, self.storage = product, instance, storage
        self._public_key, self._http, self._timeout = public_key, http or _urllib, timeout

    @staticmethod
    def decide_validate(status: Optional[int], body: Any,
                        verify: Callable[[str], TokenResult]) -> Tuple[str, Optional[Dict[str, Any]]]:
        """The re-check table from the spec, as a pure function so the test vectors can drive it:
        ("replace", claims), ("keep", None) or ("drop", None). `status` None = network error. An
        answer that can't be verified is no answer: only definitive verdicts remove a license."""
        if status == 200 and isinstance(body, dict):
            if body.get("status") in ("revoked", "refunded"):
                return "drop", None
            if body.get("status") == "ok" and isinstance(body.get("token"), str):
                v = verify(body["token"])
                if v.valid:
                    return "replace", v.claims
            return "keep", None
        if status == 404 and isinstance(body, dict) and body.get("detail") in DROPPING:
            return "drop", None
        return "keep", None

    def activate(self, key: str, email: Optional[str] = None) -> Dict[str, Any]:
        """Activate this site or machine and store the license. Raises LicenseError with a sentence
        to show the user; nothing is stored then. Returns the verified claims (plan, entitlements,
        expires_at...)."""
        key = key.strip()
        status, body = self._call("POST", "/v1/activate", self._body(key, email))
        if status != 200:
            raise self._refusal(status, body)
        token = body.get("token") if isinstance(body, dict) else None
        v = self._verify(token) if isinstance(token, str) else TokenResult(False)
        if not v.valid:
            raise LicenseError(200, "The server's answer couldn't be verified. Nothing was stored.")
        t = int(time.time())
        self.storage.set({"key": key, "token": token, "checked_at": t, "tried_at": t})
        return v.claims

    def status(self) -> LicenseStatus:
        """The stored license, checked offline. Call it as often as you like; no network."""
        s = self.storage.get() or {}
        if not isinstance(s.get("token"), str):
            return LicenseStatus("none")
        v = self._verify(s["token"])
        if v.valid:
            return LicenseStatus("grace" if v.in_grace else "active", v.claims)
        return LicenseStatus("expired" if v.reason == "expired" else "none", reason=v.reason)

    def has_entitlement(self, name: str) -> bool:
        """Gate features on entitlements from a verified token, never on a flag the user can edit."""
        e = (self.status().claims or {}).get("entitlements")
        return isinstance(e, list) and name in e

    def revalidate(self) -> str:
        """The background re-check: replaces the token, keeps it, or drops the license exactly as
        the spec's table says. Never raises on server trouble. Returns replace, keep, drop or none."""
        s = self.storage.get() or {}
        if not isinstance(s.get("key"), str):
            return "none"
        t = int(time.time())
        # Claim the attempt first, so callers arriving during a slow check don't all re-check.
        self.storage.set({**s, "tried_at": t})
        status, body = self._call("POST", "/v1/validate", self._body(s["key"]))
        action, _ = self.decide_validate(status, body, self._verify)
        if action == "replace":
            self.storage.set({**s, "token": body["token"], "checked_at": t, "tried_at": t})
        elif action == "drop":
            self.storage.clear()
        return action

    def revalidate_if_due(self, every_days: float = 5) -> str:
        """Call at startup or from a timer: re-checks once `every_days` have passed since the last
        success, and retries a failed attempt after 6 hours. Cheap when nothing is due. Returns
        not-due, or what revalidate() returned."""
        s = self.storage.get() or {}
        if not isinstance(s.get("key"), str):
            return "none"
        t = time.time()
        if t - (s.get("checked_at") or 0) < every_days * DAY or t - (s.get("tried_at") or 0) < RETRY:
            return "not-due"
        return self.revalidate()

    def deactivate(self) -> None:
        """Free this seat. The local license is removed when the server confirms (or says it wasn't
        active); a network failure raises LicenseError and keeps it, so the user can retry."""
        s = self.storage.get() or {}
        if not isinstance(s.get("key"), str):
            return
        status, body = self._call("POST", "/v1/deactivate", self._body(s["key"]))
        if status not in (200, 404):
            raise self._refusal(status, body)
        self.storage.clear()

    def check_for_update(self, current_version: str, channel: str = "stable",
                         target: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """The newest release when it is newer than `current_version`, else None. Its download_url
        is absolute and valid for 15 minutes, so download right away. Pass `target` (for example
        "linux-x86_64") to get that platform's build and its `signature`. Raises LicenseError when
        the license can't get updates (expired, revoked, refunded)."""
        s = self.storage.get() or {}
        if not isinstance(s.get("key"), str):
            return None
        q = {"product": self.product, "version": current_version, "channel": channel}
        if target is not None:
            q["target"] = target
        status, body = self._call("GET", "/v1/update?" + urllib.parse.urlencode(q), headers={"X-License-Key": s["key"]})
        if status == 404:
            return None  # nothing published yet, or no build for this platform
        if status != 200:
            raise self._refusal(status, body)
        if not isinstance(body, dict) or not isinstance(body.get("latest"), str) \
                or not isinstance(body.get("download_url"), str) \
                or compare_versions(body["latest"], current_version) <= 0:
            return None
        # Relative to the account URL: appended like every path here, never resolved against the host.
        if not re.match(r"https?://", body["download_url"], re.I):
            body = {**body, "download_url": self._base + body["download_url"]}
        return body

    # --- internals -------------------------------------------------------------------------
    def _verify(self, token: str) -> TokenResult:
        return verify_token(token, self._public_key, self.product, self.instance.id)

    def _body(self, key: str, email: Optional[str] = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {"license_key": key, "product": self.product, "instance": self.instance.to_dict()}
        if email:
            body["email"] = email
        return body

    def _call(self, method: str, path: str, body: Optional[dict] = None,
              headers: Optional[Dict[str, str]] = None) -> Tuple[Optional[int], Any]:
        data = None if body is None else json.dumps(body, separators=(",", ":"))
        try:
            status, text = self._http(method, self._base + path, data, self._timeout, headers or {})
        except Exception:  # noqa: BLE001  (a broken transport is a network error)
            return None, None
        if status is None:
            return None, None
        try:
            return int(status), json.loads(text)
        except (TypeError, ValueError):
            return int(status), text

    @staticmethod
    def _refusal(status: Optional[int], body: Any) -> LicenseError:
        detail = body.get("detail") if isinstance(body, dict) and isinstance(body.get("detail"), str) else ""
        if status is None:
            return LicenseError(None, "Couldn't reach the license server. Try again later.")
        if status == 429:
            return LicenseError(429, detail or "Too many attempts. Wait a minute and try again.")
        if status >= 500:
            return LicenseError(status, "The license server is having trouble. Try again later.")
        return LicenseError(status, detail or f"The license server refused ({status}).")
