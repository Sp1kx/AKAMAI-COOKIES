"""
Source-integrity verification for the Akamai solver server.

SHA-256 hashes of the protected sources are stored in integrity_baseline.json
together with an HMAC over the canonical JSON of those hashes. The HMAC key
(env INTEGRITY_KEY, else integrity.key, else auto-generated) is what stops an
attacker from editing a source file AND re-writing the baseline to match:
without the key they cannot forge a valid mac.

Stdlib only. CLI:
    python integrity.py            -> verify, print JSON result, exit 1 if not ok
    python integrity.py baseline   -> re-sign the baseline from current files
"""

import hashlib
import hmac
import json
import os
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent

PROTECTED = [
    MODULE_DIR / "akamai_proxy_server.py",
    MODULE_DIR / "akamai_requests_solver.py",
]

BASELINE_PATH = MODULE_DIR / "integrity_baseline.json"
KEY_PATH = MODULE_DIR / "integrity.key"

# Where the active key came from: "env", "file", or "generated". A missing
# baseline is only safe to bootstrap when the key itself was just generated --
# otherwise a baseline must have existed and its absence means someone deleted
# it in order to re-trust tampered sources.
KEY_ORIGIN = "unknown"


def hash_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _canonical(files: dict) -> bytes:
    return json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _decode_key(raw) -> bytes:
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    raw = raw.strip()
    try:
        decoded = bytes.fromhex(raw)
        if decoded:
            return decoded
    except ValueError:
        pass
    return raw.encode("utf-8")


def load_key() -> bytes:
    global KEY_ORIGIN
    env_key = os.environ.get("INTEGRITY_KEY", "")
    if env_key and env_key.strip():
        KEY_ORIGIN = "env"
        return _decode_key(env_key)
    if KEY_PATH.exists():
        try:
            key = _decode_key(KEY_PATH.read_bytes())
        except OSError:
            pass
        else:
            KEY_ORIGIN = "file"
            return key
    key = secrets.token_bytes(32)
    KEY_PATH.write_bytes(key.hex().encode("ascii"))
    try:
        os.chmod(KEY_PATH, 0o600)
    except OSError:
        pass
    KEY_ORIGIN = "generated"
    print(
        "[integrity] WARNING: INTEGRITY_KEY was not set — generated a random key at "
        f"{KEY_PATH} (mode 0600). Set INTEGRITY_KEY explicitly (hex or utf-8) so the "
        "key survives machine moves and can be backed up separately.",
        file=sys.stderr,
        flush=True,
    )
    return key


def build_baseline(key: bytes) -> dict:
    files = {p.name: hash_file(p) for p in PROTECTED}
    mac = hmac.new(key, _canonical(files), hashlib.sha256).hexdigest()
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "files": files,
        "mac": mac,
    }
    tmp = BASELINE_PATH.with_name(BASELINE_PATH.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, BASELINE_PATH)
    return payload


def verify(key: bytes) -> dict:
    result = {
        "ok": False,
        "missing_baseline": False,
        "mac_valid": False,
        "tampered": [],
        "current": {},
        "expected": {},
        "reason": None,
    }

    if not BASELINE_PATH.exists():
        result["missing_baseline"] = True
        result["reason"] = f"baseline not found at {BASELINE_PATH.name}"
        return result

    try:
        data = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
        expected = data["files"]
        mac = data["mac"]
        if not isinstance(expected, dict) or not isinstance(mac, str):
            raise ValueError("baseline has wrong shape")
        expected = {str(k): str(v) for k, v in expected.items()}
    except Exception as exc:
        result["reason"] = f"baseline unreadable or corrupt: {type(exc).__name__}: {exc}"
        return result

    result["expected"] = expected
    result["mac_valid"] = hmac.compare_digest(
        hmac.new(key, _canonical(expected), hashlib.sha256).hexdigest(), mac
    )

    current = {}
    for name in list(expected) + [p.name for p in PROTECTED if p.name not in expected]:
        path = MODULE_DIR / name
        current[name] = hash_file(path) if path.exists() else None
    result["current"] = current
    result["tampered"] = sorted(n for n, h in current.items() if h != expected.get(n))

    if not result["mac_valid"]:
        result["reason"] = (
            "baseline HMAC invalid — the baseline was modified without the key, "
            "or INTEGRITY_KEY does not match the key that signed it"
        )
    elif result["tampered"]:
        result["reason"] = "file hash(es) differ from the signed baseline"
    result["ok"] = result["mac_valid"] and not result["tampered"]
    return result


def _main() -> int:
    key = load_key()
    if len(sys.argv) > 1 and sys.argv[1] == "baseline":
        payload = build_baseline(key)
        print(json.dumps(payload, indent=2))
        return 0
    state = verify(key)
    print(json.dumps(state, indent=2))
    return 0 if state["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(_main())
