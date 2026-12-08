# Signet Python SDK

[Signet](https://signetzero.com/) licensing for Python apps: CLI and AI tools, desktop apps (PyInstaller, Briefcase,
Nuitka), and servers. Activate a key, check it offline whenever you like, re-check it
in the background, free the seat, and find updates. One file, standard library only.

Setup, from the console to the first check, is in the [Python SDK guide](https://signetzero.com/docs/sdks/python-sdk/) on
[signetzero.com](https://signetzero.com/). To build a licensed command-line tool step by step, read
[How to Add License Keys to a Python CLI Tool](https://signetzero.com/python-cli-license-keys/).

It implements the [client spec](https://signetzero.com/docs/sdks/client-spec/) (`<server>/kit/spec.md`) exactly, and its tests run every
case in the kit's test vectors. Tokens are verified with the `cryptography` package when
it is installed, and with a built-in Ed25519 check written to RFC 8032 otherwise (about
4 ms per check instead of 0.2 ms). Needs Python 3.9+.

## Install

Install it from PyPI:

```
pip install signet-license
```

Add `[fast]` to pull in `cryptography` for faster checks: `pip install "signet-license[fast]"`.
You can also copy `signet_license.py` into your app.

## Quick start (a CLI or desktop app)

```python
from pathlib import Path
from signet_license import FileStorage, Instance, LicenseClient, LicenseError

LICENSE_PUBLIC_KEY = "<64 hex characters>"  # in your code, never in a setting
data = Path.home() / ".my-app"              # your app's private data folder

license = LicenseClient(
    "https://api.example.com/t/your-account",  # from the console (Settings)
    "my-app",                                  # the product's ID
    LICENSE_PUBLIC_KEY,
    Instance.machine(data / "install-id"),     # a random ID kept in that file
    FileStorage(data / "license.json"),
)

# Activation (a command, a dialog)
try:
    license.activate(key)
except LicenseError as e:
    print(e.detail)  # a sentence written for the user

# Whenever you need it: offline, instant
s = license.status()              # s.state: active, grace, expired or none
if license.has_entitlement("pro"):
    ...                           # premium features
if s.state == "grace":
    ...                           # show a renewal notice

# At startup or on a timer: only calls the server when a re-check is due
license.revalidate_if_due()
```

`Instance.machine()` creates a random ID on first run and sends its SHA-256: no
hostnames, MAC addresses or serials. A reinstall that loses the file counts as a new
machine, so call `license.deactivate()` from your uninstall or "sign out" command.
For something served on a domain, use `Instance.domain(configured_url)`: it reduces
the URL to the bare host the same way the server does. Pass the URL your app is
configured with, never a request's `Host` header (the visitor controls it).

## A web app (Django, Flask, FastAPI)

```python
license = LicenseClient(SERVER_URL, "my-app", LICENSE_PUBLIC_KEY,
                        Instance.domain(settings.SITE_URL),
                        FileStorage(BASE_DIR / "var" / "license.json"))

# a middleware or decorator
if not license.has_entitlement("pro"):
    ...  # 402, or hide the feature

# a scheduled job (cron, Celery beat): keep re-checks off the request path
license.revalidate_if_due()
```

## What it handles for you

- **Verification in the spec's order:** three parts, EdDSA only (no `none`, no HMAC),
  the signature over the bytes as received, `exp`, then product and instance.
  `status().reason` says which step failed.
- **Re-check rules:** a verified token replaces the stored one; only `revoked`,
  `refunded`, `Instance not activated` and `Unknown license key` remove a license.
  Outages, proxies, captive portals and bad signatures keep it, and a failed attempt is
  retried after 6 hours. The attempt is recorded before the call, so several processes
  starting during a slow re-check don't all repeat it.
- **HTTPS only**, with plain HTTP allowed for `localhost` while developing.
- **Paths are appended to your account URL**, never resolved against the host, so
  `/t/<account>` is kept. The same goes for update download links.
- **No malleable signatures:** the built-in check refuses a non-canonical `S`.

## Updates

Publishing a release in the console is covered in [Ship an update](https://signetzero.com/docs/releases/ship-an-update/).

```python
update = license.check_for_update(__version__)  # None when up to date
if update:
    ...  # update["download_url"] is valid for 15 minutes: download right away
```

Versions compare numerically (1.10.0 is newer than 1.9.2) and a pre-release sorts below
its release (2.0.0-beta is older than 2.0.0). A platform build is asked for with
`target`, for example `check_for_update(__version__, target="linux-x86_64")`; its
`signature` is yours to verify before installing.

## Where to keep the license

`FileStorage` writes JSON (mode 600) and replaces the file in one step, so a reader
never sees half a write. It holds the license key, so keep it with the app's private
data. To keep it elsewhere (a database row, the system keychain), pass any object with
`get()`, `set(dict)` and `clear()`.

The default transport is `urllib` from the standard library, with the system's
certificates. To use `requests` or `httpx` (a proxy, your own certificates), pass
`http=` a function `(method, url, json_text_or_None, timeout, headers) -> (status, body_text)`,
(`headers` is a dict to send on the request, possibly empty) returning `(None, "")` on a network error.

## A note on Python

Python ships as readable bytecode, so a user who edits your code can remove any check,
even in a frozen build. What this stops is the common case: a key shared between
machines, a refunded copy that keeps working, a copy installed past its seats. Keep the
public key in your code (not in a config file or setting the user can change), so
nobody can swap in their own and sign their own tokens.

## Developing against the sandbox

Test without real customers first: the [sandbox guide](https://signetzero.com/docs/getting-started/sandbox-testing/) explains the setup.

Point the server URL at `<your server URL>/sandbox` and use the sandbox public key from
`<server>/kit/keys.json`. The test keys `TEST-VALID`, `TEST-LIFETIME`, `TEST-EXPIRED`,
`TEST-REVOKED`, `TEST-SEATS-FULL` and `TEST-SERVER-DOWN` behave as the spec lists. The
sandbox key must never ship in your app: switch to the live key and server URL for
release builds.

## Development

```
python -m pytest tests          # or without pytest: python tests/test_python_sdk.py
```

The tests run the kit's vectors through both signature checks, compare the built-in one
with `cryptography` and RFC 8032's own vectors, then drive the client against a scripted
server. Tested on Python 3.13 and 3.15, and end to end against a running server: the
sandbox test keys, then a live license through update, download and revocation.

## Other languages

Signet has SDKs for ten languages, all built on the same client spec: see
[Signet SDKs](https://signetzero.com/docs/sdks/).
