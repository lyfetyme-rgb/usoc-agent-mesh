"""OEKP evidence ledger: append-only, hash-chained, signed, fsync'd, single-writer.

Guarantees: O(1) append; crash-safe (a torn tail is detected on open, never silently accepted); one writer
process enforced by an exclusive file lock; every record names the signing key (kid) so keys can rotate.
For WORM retention, place the file on object-lock/immutable storage.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import threading
import time
from pathlib import Path

from usoc.core.events import b64, canonical
from usoc.core.keys import KeyResolutionError, KeyRing

try:
    import fcntl  # type: ignore

    def _lock_file(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _unlock_file(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)
except Exception:  # pragma: no cover - non-POSIX fallback
    fcntl = None
    import msvcrt  # type: ignore

    def _lock_file(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise BlockingIOError("ledger locked") from exc

    def _unlock_file(fd: int) -> None:
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            pass

GENESIS = "0" * 64


class LedgerCorrupt(Exception):
    ...


class LedgerLocked(Exception):
    ...


class Ledger:
    SOURCE = "oekp"

    def __init__(self, path, key, kid: str, retention_days: int = 2555, clock=time.time):
        self.path, self.key, self.kid, self.retention, self.clock = Path(path), key, kid, retention_days, clock
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            _lock_file(self._fd)
        except Exception:
            os.close(self._fd)
            raise LedgerLocked(str(self.path))
        self._mu = threading.Lock()
        self._seq, self._head = 0, GENESIS
        self._recover()

    def _pread_last(self, size: int) -> bytes:
        if size <= 0:
            return b""
        if hasattr(os, "pread"):
            return os.pread(self._fd, 1, size - 1)
        # Windows fallback: read via a separate handle without disturbing append offset.
        with open(self.path, "rb") as f:
            f.seek(size - 1)
            return f.read(1)

    def _recover(self) -> None:
        size = os.fstat(self._fd).st_size
        if size and self._pread_last(size) != b"\n":
            raise LedgerCorrupt("torn tail: file does not end with newline")
        last = None
        for last in self.records():
            pass
        if last:
            self._seq, self._head = int(last["seq"]) + 1, str(last["hash"])

    def records(self):
        # Read from the locked fd so verification works while the ledger is open (including on Windows).
        with os.fdopen(os.dup(self._fd), "rb", closefd=True) as f:
            f.seek(0)
            for n, raw in enumerate(f):
                try:
                    yield json.loads(raw)
                except ValueError as exc:
                    raise LedgerCorrupt(f"line {n}: unparsable") from exc

    def append(self, kind: str, data: dict) -> dict:
        with self._mu:
            now = self.clock()
            rec = {
                "seq": self._seq,
                "ts": now,
                "kind": kind,
                "data": data,
                "prev": self._head,
                "kid": self.kid,
                "retain_until": now + self.retention * 86400,
            }
            rec["hash"] = hashlib.sha256(canonical(rec)).hexdigest()
            rec["sig"] = b64(self.key.sign(rec["hash"].encode()))
            line = (json.dumps(rec, separators=(",", ":"), allow_nan=False) + "\n").encode()
            os.write(self._fd, line)
            os.fsync(self._fd)
            self._seq, self._head = rec["seq"] + 1, rec["hash"]  # advance only after durable write
            return rec

    def verify(self, keyring: KeyRing) -> int:
        """Streaming verification. Returns record count or raises LedgerCorrupt naming the first bad seq."""
        prev, n = GENESIS, 0
        for i, r in enumerate(self.records()):
            body = {k: v for k, v in r.items() if k not in ("hash", "sig")}
            if r.get("seq") != i:
                raise LedgerCorrupt(f"seq {i}: sequence gap/reorder")
            if r.get("prev") != prev:
                raise LedgerCorrupt(f"seq {i}: broken chain")
            if hashlib.sha256(canonical(body)).hexdigest() != r.get("hash"):
                raise LedgerCorrupt(f"seq {i}: content altered")
            try:
                keyring.resolve(r["kid"], self.SOURCE, r["ts"]).verify(base64.b64decode(r["sig"]), r["hash"].encode())
            except (KeyResolutionError, Exception) as e:
                raise LedgerCorrupt(f"seq {i}: signature/key: {e}") from e
            prev, n = r["hash"], n + 1
        return n

    @property
    def head(self) -> str:
        return self._head

    def anchor_to_git(self, repo_dir, message="OEKP anchor"):
        """Externally witness the chain head: commit + push the ledger."""
        def git(*a):
            subprocess.run(["git", "-C", str(repo_dir), *a], check=True, capture_output=True)

        git("add", str(self.path))
        git("commit", "-m", f"{message} {self.head[:12]}")
        git("push")

    def close(self) -> None:
        if self._fd >= 0:
            try:
                _unlock_file(self._fd)
            finally:
                os.close(self._fd)
                self._fd = -1
