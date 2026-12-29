"""Fixed, CI-only bounded memory fixture; never accepts workload input."""
OOM_CODE = """import os
import time
from pathlib import Path

def read(path):
    with open(path, 'r', encoding='ascii') as stream:
        value = stream.read(4097)
    if len(value) > 4096:
        raise ValueError('Oversized cgroup evidence')
    return value.strip()

root = Path('/sys/fs/cgroup')
# Do not allocate unless the exact reduced fixture limits are effective.
if (read('/proc/self/cgroup') != '0::/'
        or read(root / 'memory.max') != '134217728'
        or read(root / 'memory.swap.max') != '0'
        or read(root / 'cpu.max') != '100000 100000'
        or read(root / 'pids.max') != '64'
        or os.getuid() != 65532 or os.geteuid() != 65532
        or os.getgid() != 65532 or os.getegid() != 65532
        or sorted(os.listdir('/sys/class/net')) != ['lo']):
    raise SystemExit(3)
current = int(read(root / 'memory.current'))
if not 0 < current < 64 * 1024 * 1024:
    raise SystemExit(3)
# Finite committed allocations, at most 160 MiB; no fork, disk or network.
# A normal completion or MemoryError is NOT accepted as an OOM kill.
blocks = []
deadline = time.monotonic() + 3.0
# Spread the fixed ramp over time so it does not race container startup.
# Keep the pauses inside the original allocation deadline.
for _ in range(20):
    time.sleep(0.05)
    if time.monotonic() >= deadline:
        raise SystemExit(4)
    blocks.append(bytearray(b'x') * (8 * 1024 * 1024))
raise SystemExit(4)
"""
