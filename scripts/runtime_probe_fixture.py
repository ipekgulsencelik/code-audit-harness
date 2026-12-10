"""Fixed synthetic runtime fixture. No audited source, network traffic or stress."""
# This constant is the only command accepted by the CI runtime adapter.
PROBE_CODE = """import json
import os
from pathlib import Path

def read(path):
    with open(path, 'r', encoding='ascii') as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError('Oversized kernel evidence')
    return data

status = dict(line.split(':', 1) for line in read('/proc/self/status').splitlines() if ':' in line)
mounts = {}
for line in read('/proc/self/mountinfo').splitlines():
    before, after = line.split(' - ', 1)
    fields = before.split()
    path = fields[4]
    if path in ('/', '/workspace', '/tmp', '/dev/shm'):
        if path in mounts:
            raise ValueError('Ambiguous mount evidence')
        mounts[path] = {'options': sorted(fields[5].split(',')), 'type': after.split()[0]}
cgroup = Path('/sys/fs/cgroup')
result = {
    'uid': os.getuid(), 'euid': os.geteuid(),
    'gid': os.getgid(), 'egid': os.getegid(),
    'groups': sorted(os.getgroups()),
    'no_new_privileges': int(status['NoNewPrivs']),
    'seccomp': int(status['Seccomp']),
    'capabilities': {key: int(status[key], 16) for key in ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb')},
    'interfaces': sorted(os.listdir('/sys/class/net')),
    'cgroup': read('/proc/self/cgroup').strip(),
    'cpu_max': read(cgroup / 'cpu.max').strip(),
    'memory_max': read(cgroup / 'memory.max').strip(),
    'swap_max': read(cgroup / 'memory.swap.max').strip(),
    'pids_max': read(cgroup / 'pids.max').strip(),
    'mounts': mounts,
    'tmp_bytes': os.statvfs('/tmp').f_frsize * os.statvfs('/tmp').f_blocks,
    'shm_bytes': os.statvfs('/dev/shm').f_frsize * os.statvfs('/dev/shm').f_blocks,
}
print(json.dumps(result, sort_keys=True, separators=(',', ':')))
"""
