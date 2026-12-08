"""Every case in the kit's test vectors (testdata/test-vectors.json), as the spec requires
of any client, with both signature checks (cryptography and the built-in one), then the
client against a scripted server.

Run with pytest, or without it: python tests/test_python_sdk.py
"""
import contextlib
import hashlib
import json
import os
import random
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import signet_license as sl  # noqa: E402
from signet_license import (  # noqa: E402
    FileStorage, Instance, LicenseClient, LicenseError, MemoryStorage, compare_versions, verify_token,
)

V = json.loads((HERE.parent / "testdata" / "test-vectors.json").read_text(encoding="utf-8"))
EXPECT = (V["public_key"]["hex"], V["expect"]["product"], V["expect"]["instance"])
HAVE_CRYPTOGRAPHY = sl._Ed25519PublicKey is not None


def token(name: str) -> str:
    return next(c["token"] for c in V["tokens"] if c["name"] == name)


@contextlib.contextmanager
def builtin_ed25519():
    """Verify with the RFC 8032 code even where cryptography is installed."""
    saved, sl._Ed25519PublicKey = sl._Ed25519PublicKey, None
    try:
        yield
    finally:
        sl._Ed25519PublicKey = saved


BACKENDS = [("built-in", builtin_ed25519)] + ([("cryptography", contextlib.nullcontext)] if HAVE_CRYPTOGRAPHY else [])


# --- the kit's vectors ------------------------------------------------------------------------
def test_token_vectors():
    for backend, use in BACKENDS:
        with use():
            for c in V["tokens"]:
                r = verify_token(c["token"], *EXPECT)
                assert r.valid == c["valid"], (backend, c["name"])
                assert c["valid"] or r.reason == c["error"], (backend, c["name"], r.reason)
            assert verify_token(token("in-grace"), *EXPECT).in_grace
            assert not verify_token(token("valid"), *EXPECT).in_grace
            assert verify_token(token("valid"), *EXPECT).claims["entitlements"] == ["pro"]


def test_validate_vectors():
    for c in V["validate_responses"]:
        action, claims = LicenseClient.decide_validate(c["status_code"], c["body"],
                                                       lambda t: verify_token(t, *EXPECT))
        assert action == c["action"], c["name"]
        assert (claims is not None) == (action == "replace"), c["name"]


# --- the built-in Ed25519 check -----------------------------------------------------------------
RFC8032 = [  # RFC 8032 section 7.1, tests 1 and 2
    ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
]


def test_builtin_ed25519_matches_rfc8032():
    for pk, msg, sig in RFC8032:
        pk, msg, sig = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
        assert sl._rfc8032_verify(pk, msg, sig)
        assert not sl._rfc8032_verify(pk, msg + b"x", sig)
        assert not sl._rfc8032_verify(pk, msg, sig[:63] + bytes([sig[63] ^ 1]))
        # S + L verifies the same equation: malleable, so it must be refused.
        s = (int.from_bytes(sig[32:], "little") + sl._Q).to_bytes(32, "little")
        assert not sl._rfc8032_verify(pk, msg, sig[:32] + s)


def test_builtin_ed25519_agrees_with_cryptography():
    if not HAVE_CRYPTOGRAPHY:
        return
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    for n in range(20):
        k = Ed25519PrivateKey.generate()
        pk = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        msg = os.urandom(n * 7)
        sig = k.sign(msg)
        bad = bytearray(sig)
        bad[n % 64] ^= 1 << (n % 8)
        for m, sg in ((msg, sig), (msg + b"!", sig), (msg, bytes(bad))):
            assert sl._rfc8032_verify(pk, m, sg) == sl._signature_ok(pk, m, sg)


def _encode(pt) -> bytes:
    zi = pow(pt[2], sl._P - 2, sl._P)
    x, y = pt[0] * zi % sl._P, pt[1] * zi % sl._P
    return (y | (x & 1) << 255).to_bytes(32, "little")


def test_builtin_ed25519_checks_both_halves():
    """Signatures whose two sides share x but not y, through a small-order public key (0, -1):
    a check that compared x alone would accept them."""
    t2 = (0, sl._P - 1, 1, 0)
    a, msg, rnd, built = _encode(t2), b"x only", random.Random(1), 0
    while built < 4:
        s = rnd.getrandbits(252)  # below L
        q = sl._mul(s, sl._G)
        neg_q = (-q[0] % sl._P, q[1], q[2], -q[3] % sl._P)
        # k even: kA is the identity, so R must be -Q + (0, -1); k odd: kA is (0, -1), so R = -Q.
        for r, odd in ((sl._add(neg_q, t2), 0), (neg_q, 1)):
            rb = _encode(r)
            if int.from_bytes(hashlib.sha512(rb + a + msg).digest(), "little") % sl._Q % 2 != odd:
                continue
            sig = rb + s.to_bytes(32, "little")
            for backend, use in BACKENDS:
                with use():
                    assert not sl._signature_ok(a, msg, sig), backend
            built += 1


# --- the client against a scripted server -----------------------------------------------------
def client(routes, storage=None):
    """routes: path -> (status, body); a None body is a network error."""
    storage = storage if storage is not None else MemoryStorage()
    calls = []

    def http(method, url, data, timeout, headers):
        path = url.replace("https://api.example.com/t/acme", "")
        calls.append({"method": method, "url": url, "headers": headers, "body": None if data is None else json.loads(data)})
        status, body = routes.get(path.split("?")[0], (404, {"detail": "Not Found"}))
        if body is None:
            return None, ""
        return status, body if isinstance(body, str) else json.dumps(body)

    c = LicenseClient("https://api.example.com/t/acme/", V["expect"]["product"], V["public_key"]["hex"],
                      Instance("machine", V["expect"]["instance"]), storage, http=http)
    return c, storage, calls


def stored(name="valid", **extra):
    return MemoryStorage({"key": "K", "token": token(name), "checked_at": 0, **extra})


def raises(f, test=lambda e: True):
    try:
        f()
    except Exception as e:  # noqa: BLE001
        return test(e)
    return False


def test_activate_and_status():
    c, s, calls = client({"/v1/activate": (200, {"status": "ok", "token": token("valid")})})
    assert c.activate(" TEST-VALID ")["product"] == "test-app"
    assert calls[0]["url"] == "https://api.example.com/t/acme/v1/activate"  # appended to the account URL
    assert calls[0]["body"]["instance"] == {"type": "machine", "id": "machine-1"}
    assert s.get()["key"] == "TEST-VALID"
    assert c.status().state == "active"
    assert c.has_entitlement("pro") and not c.has_entitlement("agency")

    c, s, _ = client({"/v1/activate": (409, {"detail": "Activation limit reached (3 of 3 seats in use)"})})
    assert raises(lambda: c.activate("TEST-SEATS-FULL"),
                  lambda e: isinstance(e, LicenseError) and e.status == 409 and "3 of 3" in e.detail)
    assert s.get() is None

    c, s, _ = client({"/v1/activate": (200, {"status": "ok", "token": token("tampered-signature")})})
    assert raises(lambda: c.activate("TEST-VALID"), lambda e: isinstance(e, LicenseError))
    assert s.get() is None
    c, _, _ = client({"/v1/activate": (200, None)})
    assert raises(lambda: c.activate("K"), lambda e: isinstance(e, LicenseError) and e.status is None)
    c, _, _ = client({"/v1/activate": (500, {"detail": "boom"})})
    assert raises(lambda: c.activate("K"), lambda e: e.status == 500 and "having trouble" in e.detail)

    def state(name):
        return client({}, stored(name))[0].status()
    assert state("in-grace").state == "grace"
    assert state("expired").state == "expired"
    assert state("wrong-instance") == sl.LicenseStatus("none", reason="instance")
    assert client({})[0].status().state == "none"


def test_revalidate():
    c, s, _ = client({"/v1/validate": (200, {"status": "ok", "token": token("lifetime")})}, stored())
    assert c.revalidate() == "replace" and s.get()["token"] == token("lifetime")
    for answer in ((503, {"detail": "down"}), (200, "<html>hotel wifi</html>"), (200, None)):
        c, s, _ = client({"/v1/validate": answer}, stored())
        assert c.revalidate() == "keep" and s.get()["token"] == token("valid") and s.get()["tried_at"] > 0
    c, s, _ = client({"/v1/validate": (200, {"status": "revoked"})}, stored())
    assert c.revalidate() == "drop" and s.get() is None

    t = time.time()
    assert client({}, stored(checked_at=t - 3600))[0].revalidate_if_due(5) == "not-due"
    assert client({}, stored(checked_at=t - 6 * 86400, tried_at=t - 60))[0].revalidate_if_due(5) == "not-due"
    assert client({"/v1/validate": (503, {})}, stored(checked_at=t - 6 * 86400))[0].revalidate_if_due(5) == "keep"
    assert client({})[0].revalidate_if_due() == "none"


def test_deactivate():
    c, s, _ = client({"/v1/deactivate": (404, {"detail": "Instance not activated"})}, stored())
    c.deactivate()
    assert s.get() is None
    c, s, _ = client({"/v1/deactivate": (200, None)}, stored())
    assert raises(c.deactivate) and s.get() is not None


def test_updates():
    answer = {"latest": "1.10.0", "changelog": None, "download_url": "/v1/download/3?lic=1&exp=9&sig=x"}
    c, _, calls = client({"/v1/update": (200, answer)}, stored())
    u = c.check_for_update("1.9.2")
    assert u["download_url"] == "https://api.example.com/t/acme/v1/download/3?lic=1&exp=9&sig=x"
    assert "license_key" not in calls[0]["url"] and calls[0]["headers"] == {"X-License-Key": "K"}
    assert c.check_for_update("1.10.0") is None  # up to date
    assert client({"/v1/update": (404, {"detail": "No releases"})}, stored())[0].check_for_update("1.0.0") is None
    c, _, _ = client({"/v1/update": (403, {"detail": "License expired"})}, stored())
    assert raises(lambda: c.check_for_update("1.0.0"), lambda e: e.detail == "License expired")
    c, _, calls = client({"/v1/update": (200, {**answer, "signature": "sig-win"})}, stored())
    assert c.check_for_update("1.0.0", "stable", "windows-x86_64")["signature"] == "sig-win"
    assert "target=windows-x86_64" in calls[0]["url"]
    c, _, _ = client({"/v1/update": (200, {**answer, "download_url": "https://cdn.example.com/f.zip"})}, stored())
    assert c.check_for_update("1.0.0")["download_url"] == "https://cdn.example.com/f.zip"  # absolute stays


def test_versions():
    assert compare_versions("1.10.0", "1.9.2") == 1
    assert compare_versions("1.2", "1.2.0") == 0
    assert compare_versions("v2.0.0", "2.0.0+build.7") == 0
    assert compare_versions("2.0.0-beta", "2.0.0") == -1
    assert compare_versions("2.0.0-rc.2", "2.0.0-rc.10") == -1
    assert compare_versions("2.0.0", "1.99") == 1


# --- setup ------------------------------------------------------------------------------------
def test_setup():
    def make(url, key=V["public_key"]["hex"]):
        return LicenseClient(url, "p", key, Instance("machine", "m"), MemoryStorage(), http=lambda *a: (200, ""))
    assert raises(lambda: make("http://api.example.com/t/acme"))  # plain http only for localhost
    assert not raises(lambda: make("http://127.0.0.1:5180/t/demo/sandbox"))
    assert not raises(lambda: make("http://localhost:5180"))
    assert raises(lambda: make("https://api.example.com", "abc123"))  # a malformed key fails at setup
    assert Instance.domain("  HTTPS://www.Shop.Example.com:8443/store?x=1 ").id == "shop.example.com"
    assert Instance.domain("shop.example.com", "Main store").to_dict() == \
        {"type": "domain", "id": "shop.example.com", "label": "Main store"}
    assert raises(lambda: Instance("server", "x")) and raises(lambda: Instance("machine", "  "))


def test_files():
    with tempfile.TemporaryDirectory() as d:
        m1 = Instance.machine(Path(d) / "install-id")
        assert len(m1.id) == 64 and all(ch in "0123456789abcdef" for ch in m1.id)
        assert Instance.machine(Path(d) / "install-id").id == m1.id  # the same on the next run
        fs = FileStorage(Path(d) / "data" / "license.json")
        assert fs.get() is None
        fs.set({"key": "K", "token": "T", "checked_at": 1})
        assert fs.get() == {"key": "K", "token": "T", "checked_at": 1}
        assert sorted(os.listdir(Path(d) / "data")) == ["license.json"]  # no temp files left
        (Path(d) / "data" / "license.json").write_text("{not json", encoding="utf-8")
        assert fs.get() is None  # a damaged file reads as no license
        fs.clear()
        fs.clear()  # twice is fine
        assert fs.get() is None


if __name__ == "__main__":  # without pytest
    failed = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"  ok    {name}")
            except Exception as e:  # noqa: BLE001
                failed += 1
                print(f"  FAIL  {name}: {e!r}")
    print(f"\n{failed} failed" if failed else f"\nall passed (signatures: {', '.join(b for b, _ in BACKENDS)})")
    sys.exit(1 if failed else 0)
