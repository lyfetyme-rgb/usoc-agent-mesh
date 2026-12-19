"""python scripts/loadtest.py 50000 -> events/sec through full admission + fan-out."""
from __future__ import annotations

import asyncio
import sys
import time

from usoc.core.events import Event
from usoc.core.keys import dev_keyring
from usoc.shell.broker import Admission, InMemoryBroker


async def main(n: int) -> None:
    ring, keys = dev_keyring("acie")
    k, kid = keys["acie"]
    b = InMemoryBroker(Admission(ring, {"acie": ("acie",)}))
    q = b.subscribe("acie")
    evs = [Event("acie.metric", "acie", {"i": i}).sign(k, kid) for i in range(n)]
    t = time.perf_counter()
    for e in evs:
        await b.publish(e)
        while q.qsize() > 1000:
            q.get_nowait()
    dt = max(time.perf_counter() - t, 1e-9)
    print(f"{n} events in {dt:.2f}s = {n/dt:,.0f} ev/s")


if __name__ == "__main__":
    asyncio.run(main(int(sys.argv[1]) if len(sys.argv) > 1 else 20000))
