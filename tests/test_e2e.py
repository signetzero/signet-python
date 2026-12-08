"""The SDK against a running server (scripts/sdk_e2e_server.py), through its default urllib
transport: the sandbox test keys, then a live license through update, download and
revocation. Skipped unless SIGNET_E2E names that server's data folder.
"""
import json
import os
import sys
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from signet_license import FileStorage, Instance, LicenseClient, LicenseError, MemoryStorage  # noqa: E402

E2E = os.environ.get("SIGNET_E2E")
BASE = "http://127.0.0.1:5191/t/demo"


def get(url, method="GET", bearer=None):
    req = urllib.request.Request(url, method=method, data=b"" if method == "POST" else None,
                                 headers={"Authorization": f"Bearer {bearer}"} if bearer else {})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status, r.read()


def refused(f, status, words=""):
    try:
        f()
    except LicenseError as e:
        return e.status == status and words in e.detail
    return False


@pytest.mark.skipif(not E2E, reason="Set SIGNET_E2E to the data folder of scripts/sdk_e2e_server.py")
def test_against_a_running_server():
    folder = Path(E2E)
    ids = json.loads((folder / "ids.json").read_text())
    keys = json.loads(get(f"{BASE}/kit/keys.json")[1])
    sandbox_key, live_key = keys["sandbox"]["hex"], keys["live"]["hex"]
    machine = Instance.machine(folder / "py-client" / "install-id", "Test laptop")

    def client(url, key, instance, storage):
        return LicenseClient(url, "cli-tool", key, instance, storage)

    def mem(key):
        return MemoryStorage({"key": key, "token": "x", "checked_at": 0})

    # sandbox
    sb = client(f"{BASE}/sandbox", sandbox_key, machine, MemoryStorage())
    claims = sb.activate("TEST-VALID")
    assert claims["plan"] == "pro" and sorted(claims["entitlements"]) == ["export", "pro"]
    assert claims["instance"] == machine.id
    assert sb.status().state == "active" and sb.has_entitlement("export")
    assert sb.revalidate() == "replace"
    sandbox_token = sb.storage.get()["token"]
    sb.deactivate()
    assert sb.status().state == "none"
    assert "exp" not in sb.activate("TEST-LIFETIME")
    assert refused(lambda: sb.activate("TEST-SEATS-FULL"), 409, "3 of 3")
    assert refused(lambda: sb.activate("TEST-EXPIRED"), 403, "expired")
    assert refused(lambda: sb.activate("TEST-SERVER-DOWN"), 503, "having trouble")
    assert refused(lambda: sb.activate("NOPE"), 404, "Unknown license key")
    revoked = client(f"{BASE}/sandbox", sandbox_key, machine, mem("TEST-REVOKED"))
    assert revoked.revalidate() == "drop" and revoked.status().state == "none"
    down = client(f"{BASE}/sandbox", sandbox_key, machine, mem("TEST-SERVER-DOWN"))
    assert down.revalidate() == "keep" and down.storage.get()["key"] == "TEST-SERVER-DOWN"
    assert sandbox_key != live_key

    # live
    file = folder / "py-client" / "license.json"
    live = client(BASE, live_key, machine, FileStorage(file))
    assert live.activate("DEMO-SDK-0001")["plan"] == "pro" and live.status().state == "active"
    swapped = client(BASE, live_key, machine, MemoryStorage({"key": "K", "token": sandbox_token}))
    assert swapped.status().reason == "signature", "a sandbox token never unlocks live"
    assert json.loads(file.read_text())["key"] == "DEMO-SDK-0001"
    assert live.revalidate() == "replace"
    assert live.revalidate_if_due() == "not-due"

    u = live.check_for_update("1.0.0")
    assert u["latest"] == "1.2.0" and u["download_url"].startswith(f"{BASE}/v1/download/")
    assert get(u["download_url"])[1] == b"zip bytes 1.2.0"
    w = live.check_for_update("1.0.0", target="windows-x86_64")
    assert w["signature"] == "sig-abc" and get(w["download_url"])[1] == b"msi bytes 1.2.0"
    assert live.check_for_update("1.2.0") is None

    other = client(BASE, live_key, Instance("machine", "a" * 64), MemoryStorage())
    third = client(BASE, live_key, Instance("machine", "b" * 64), MemoryStorage())
    other.activate("DEMO-SDK-0001")
    assert refused(lambda: third.activate("DEMO-SDK-0001"), 409), "the plan's 2 seats are enforced"
    other.deactivate()
    assert third.activate("DEMO-SDK-0001")["plan"] == "pro", "freeing a seat lets another machine in"

    assert get(f"http://127.0.0.1:5191/admin/api/licenses/{ids['license_id']}/revoke", "POST", ids["console_token"])[0] == 200
    assert live.revalidate() == "drop" and live.status().state == "none"
    assert not file.exists()
    assert refused(lambda: live.activate("DEMO-SDK-0001"), 403, "revoked")
