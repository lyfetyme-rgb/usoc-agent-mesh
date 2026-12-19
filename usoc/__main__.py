"""USOC-next operational CLI (minimal, offline-safe).

Examples:
  python -m usoc status
  python -m usoc verify-ledger path/to/ledger.jsonl --pubkey-b64 <ed25519-pub-raw-b64>
"""
from __future__ import annotations

import argparse
import base64
import json
import sys

from usoc.core.keys import KeyRecord, KeyRing
from usoc.oekp.ledger import Ledger
from usoc.subsystems.catalog import CATALOG


def _cmd_status(_: argparse.Namespace) -> int:
    rows = [{"name": k, "status": "not_configured", "needs": v} for k, v in CATALOG.items()]
    print(json.dumps(rows, indent=2))
    return 0


def _cmd_verify_ledger(args: argparse.Namespace) -> int:
    # Verification requires the public key for the OEKP source; we reconstruct a keyring.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(args.pubkey_b64, validate=True))
    ring = KeyRing([KeyRecord(args.kid, Ledger.SOURCE, pub)])
    # Open read-only by copying to Ledger API expectations? Ledger opens rw for single-writer.
    # For verification of an existing file, use a lightweight path: construct then verify.
    # We require write lock; for operational use point at a copy or stopped writer.
    # Fallback: manual verify without lock by reading records directly.
    from usoc.oekp.ledger import GENESIS, LedgerCorrupt, canonical
    import hashlib

    prev = GENESIS
    n = 0
    with open(args.path, "rb") as f:
        for i, line in enumerate(f):
            r = json.loads(line)
            body = {k: v for k, v in r.items() if k not in ("hash", "sig")}
            if r.get("seq") != i:
                raise LedgerCorrupt(f"seq {i}: sequence gap/reorder")
            if r.get("prev") != prev:
                raise LedgerCorrupt(f"seq {i}: broken chain")
            if hashlib.sha256(canonical(body)).hexdigest() != r.get("hash"):
                raise LedgerCorrupt(f"seq {i}: content altered")
            ring.resolve(r["kid"], Ledger.SOURCE, r["ts"]).verify(base64.b64decode(r["sig"]), r["hash"].encode())
            prev, n = r["hash"], n + 1
    print(json.dumps({"ok": True, "records": n, "head": prev}))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="usoc")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("status", help="Show subsystem catalog status (no live connectors).")
    s.set_defaults(func=_cmd_status)
    v = sub.add_parser("verify-ledger", help="Verify an OEKP ledger file (offline).")
    v.add_argument("path")
    v.add_argument("--kid", required=True)
    v.add_argument("--pubkey-b64", required=True, help="Raw Ed25519 public key, base64")
    v.set_defaults(func=_cmd_verify_ledger)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
