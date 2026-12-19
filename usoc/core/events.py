"""Versioned, signed, expiring event envelope (Ed25519). The signature covers every field except `sig`."""
from __future__ import annotations

import base64
import json
import time
import uuid
from dataclasses import asdict, dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SCHEMA_VERSION = 1


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


@dataclass
class Event:
    topic: str
    source: str
    payload: dict
    kid: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    ts: float = field(default_factory=time.time)
    ttl: float = 60.0
    v: int = SCHEMA_VERSION
    sig: str = ""

    def body(self) -> dict:
        return {k: v for k, v in asdict(self).items() if k != "sig"}

    def sign(self, key: Ed25519PrivateKey, kid: str) -> "Event":
        self.kid = kid
        self.sig = b64(key.sign(canonical(self.body())))
        return self

    def verify(self, pub: Ed25519PublicKey) -> bool:
        try:
            pub.verify(base64.b64decode(self.sig, validate=True), canonical(self.body()))
            return True
        except (InvalidSignature, ValueError):
            return False

    def to_json(self) -> str:
        return json.dumps(asdict(self), allow_nan=False)

    @classmethod
    def from_json(cls, s: str) -> "Event":
        return cls(**json.loads(s))


def load_private(b64_raw: str) -> Ed25519PrivateKey:
    """Fetch the value from KMS/Vault at process start; never from the repo or an image layer."""
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(b64_raw, validate=True))
