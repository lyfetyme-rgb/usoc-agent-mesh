"""Key registry with key IDs, validity windows, per-key source binding and time-scoped revocation."""
from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


class KeyResolutionError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class KeyRecord:
    kid: str
    source: str  # a key is only valid for ONE source: prevents source spoofing
    public: Ed25519PublicKey
    not_before: float = 0.0
    not_after: float = float("inf")


class KeyRing:
    def __init__(self, records=()):
        self._keys: dict[str, KeyRecord] = {}
        self._revoked_at: dict[str, float] = {}
        for r in records:
            self.add(r)

    def add(self, r: KeyRecord) -> None:
        self._keys[r.kid] = r

    def revoke(self, kid: str, at: float) -> None:
        self._revoked_at[kid] = at

    def resolve(self, kid: str, source: str, at: float) -> Ed25519PublicKey:
        r = self._keys.get(kid)
        if r is None:
            raise KeyResolutionError("unknown_kid")
        if r.source != source:
            raise KeyResolutionError("kid_source_mismatch")
        if not (r.not_before <= at <= r.not_after):
            raise KeyResolutionError("outside_validity_window")
        if at >= self._revoked_at.get(kid, float("inf")):
            raise KeyResolutionError("revoked")
        return r.public


def dev_keyring(*sources: str):
    """DEV/TEST ONLY. Returns (KeyRing, {source: (private_key, kid)})."""
    ring, priv = KeyRing(), {}
    for s in sources:
        k = Ed25519PrivateKey.generate()
        kid = f"{s}-dev-1"
        ring.add(KeyRecord(kid, s, k.public_key()))
        priv[s] = (k, kid)
    return ring, priv
