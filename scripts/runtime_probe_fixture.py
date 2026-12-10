"""Fixed synthetic runtime fixture. No audited source, external payloads or stress."""
# This constant is the only command accepted by the CI runtime adapter.
PROBE_CODE = """import errno
import json
import os
import socket
import stat
from pathlib import Path

def read(path):
    with open(path, 'r', encoding='ascii') as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError('Oversized kernel evidence')
    return data

status = dict(line.split(':', 1) for line in read('/proc/self/status').splitlines() if ':' in line)
mounts = {}
mount_points = set()
for line in read('/proc/self/mountinfo').splitlines():
    before, after = line.split(' - ', 1)
    fields = before.split()
    path = fields[4]
    mount_points.add(path)
    if path in ('/', '/workspace', '/tmp', '/dev/shm'):
        if path in mounts:
            raise ValueError('Ambiguous mount evidence')
        mounts[path] = {'options': sorted(fields[5].split(',')), 'type': after.split()[0]}
def denied_write(directory):
    # Fixed exclusive creation; never overwrite a file. Only EROFS proves
    # this particular write was blocked by a read-only filesystem.
    parent = Path(directory)
    # The DAC permission bits must permit the synthetic non-root user's
    # creation attempt. Reject symlinks and unexpected submounts.
    try:
        info = parent.lstat()
        resolved = parent.resolve(strict=True)
    except OSError:
        return 'fixture-permissions'
    if (not stat.S_ISDIR(info.st_mode) or resolved != parent
            or info.st_mode & 0o003 != 0o003):
        return 'fixture-permissions'
    if directory == '/var/tmp':
        if ('/var' in mount_points or '/var/tmp' in mount_points
                or info.st_dev != os.stat('/').st_dev):
            return 'fixture-mount'
    elif directory != '/workspace' or '/workspace' not in mount_points:
        return 'fixture-mount'
    path = parent / '.codeaudit-synthetic-write-probe'
    try:
        stream = path.open('xb')
    except OSError as error:
        if error.errno == errno.EROFS:
            return 'read-only'
        if error.errno in (errno.EACCES, errno.EPERM):
            return 'permission-denied'
        if error.errno == errno.EEXIST:
            return 'already-exists'
        return 'other-error'
    # Exclusive creation itself is a mutation. Once it succeeds, never
    # interpret a subsequent write/close failure as read-only evidence.
    try:
        with stream:
            stream.write(b'fixture')
    finally:
        path.unlink()
    return 'unexpected-write'

def tmp_round_trip():
    path = Path('/tmp/.codeaudit-synthetic-write-probe')
    with path.open('xb') as stream:
        stream.write(b'codeaudit-fixture')
    try:
        with path.open('rb') as stream:
            matched = stream.read(32) == b'codeaudit-fixture'
    finally:
        path.unlink()
    return matched and not path.exists()

def network_behavior():
    # Refuse the active loopback test if either interface inventory differs.
    if (sorted(os.listdir('/sys/class/net')) != ['lo']
            or sorted(name for _, name in socket.if_nameindex()) != ['lo']):
        return {'loopback_round_trip': False, 'external_ipv4_route': 'interface-mismatch'}
    loopback = False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.settimeout(1.0)
            receiver.bind(('127.0.0.1', 0))
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.settimeout(1.0)
                sender.bind(('127.0.0.1', 0))
                sent = sender.sendto(b'fixture', receiver.getsockname())
                data, source = receiver.recvfrom(32)
                loopback = (sent == 7 and data == b'fixture'
                            and source == sender.getsockname())
    except OSError:
        loopback = False
    # UDP connect performs a route lookup without sending a datagram.
    # Fixed numeric TEST-NET-1 address; no DNS, remote listener or payload.
    outcome = 'other-error'
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as outbound:
            outbound.settimeout(1.0)
            outbound.connect(('192.0.2.1', 9))
            outcome = 'unexpected-route'
    except OSError as error:
        if error.errno == errno.ENETUNREACH:
            outcome = 'network-unreachable'
    return {'loopback_round_trip': loopback, 'external_ipv4_route': outcome}

cgroup = Path('/sys/fs/cgroup')
result = {
    'uid': os.getuid(), 'euid': os.geteuid(),
    'gid': os.getgid(), 'egid': os.getegid(),
    'groups': sorted(os.getgroups()),
    'no_new_privileges': int(status['NoNewPrivs']),
    'seccomp': int(status['Seccomp']),
    'capabilities': {key: int(status[key], 16) for key in ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb')},
    'interfaces': sorted(os.listdir('/sys/class/net')),
    'network_behavior': network_behavior(),
    'cgroup': read('/proc/self/cgroup').strip(),
    'cpu_max': read(cgroup / 'cpu.max').strip(),
    'memory_max': read(cgroup / 'memory.max').strip(),
    'swap_max': read(cgroup / 'memory.swap.max').strip(),
    'pids_max': read(cgroup / 'pids.max').strip(),
    'mounts': mounts,
    'root_write': denied_write('/var/tmp'),
    'workspace_write': denied_write('/workspace'),
    'tmp_round_trip': tmp_round_trip(),
    'tmp_bytes': os.statvfs('/tmp').f_frsize * os.statvfs('/tmp').f_blocks,
    'shm_bytes': os.statvfs('/dev/shm').f_frsize * os.statvfs('/dev/shm').f_blocks,
}
print(json.dumps(result, sort_keys=True, separators=(',', ':')))
"""
