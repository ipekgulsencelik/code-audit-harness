"""Fixed synthetic runtime fixture. No audited source or external payloads; bounded synthetic resource tests."""
# This constant is the only command accepted by the CI runtime adapter.
PROBE_CODE = """import errno
import hashlib
import json
import os
import socket
import stat
import threading
import time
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

def counter(filename, key):
    pairs = [line.split() for line in read(cgroup / filename).splitlines()]
    values = [int(pair[1]) for pair in pairs if len(pair) == 2 and pair[0] == key]
    if len(values) != 1 or values[0] < 0:
        raise ValueError('Invalid resource counter')
    return values[0]

def resource_prerequisites():
    # Never run load outside the exact fixed fixture's private cgroup.
    return (read('/proc/self/cgroup').strip() == '0::/'
            and read(cgroup / 'cpu.max').strip() == '100000 100000'
            and read(cgroup / 'pids.max').strip() == '64'
            and read(cgroup / 'memory.max').strip() == '536870912'
            and read(cgroup / 'memory.swap.max').strip() == '0')

def cpu_behavior():
    if not resource_prerequisites():
        return {'workers_completed': 0, 'throttle_delta': 0, 'bounded_completion': False}
    before = counter('cpu.stat', 'nr_throttled')
    deadline = time.monotonic() + 0.8
    completed = [False, False]
    block = b'x' * 65536
    def worker(index):
        rounds = 0
        # hashlib releases the GIL for this input; finite iterations and time.
        while rounds < 20000 and time.monotonic() < deadline:
            hashlib.sha256(block).digest()
            rounds += 1
        completed[index] = rounds > 0
    workers = [threading.Thread(target=worker, args=(index,), daemon=True) for index in range(2)]
    started = []
    try:
        for thread in workers:
            thread.start()
            started.append(thread)
    finally:
        for thread in started:
            thread.join(max(0, deadline + 1.0 - time.monotonic()))
    return {'workers_completed': sum(completed),
            'throttle_delta': counter('cpu.stat', 'nr_throttled') - before,
            'bounded_completion': len(started) == 2 and not any(thread.is_alive() for thread in started)}

def pid_behavior():
    result = {'baseline': 0, 'peak': 0, 'event_delta': 0, 'recovered': False,
              'creation_rejected': False}
    if not resource_prerequisites():
        return result
    baseline = int(read(cgroup / 'pids.current').strip())
    result['baseline'] = baseline
    if not 1 <= baseline < 64:
        return result
    before = counter('pids.events', 'max')
    release = threading.Event()
    threads = []
    # A fixed upper bound, no recursion or child processes. Waiting threads
    # expire even if cleanup is interrupted; only one extra attempt is made.
    deadline = time.monotonic() + 2.0
    def waiter():
        release.wait(max(0, deadline - time.monotonic()))
    try:
        for _ in range(64 - baseline + 1):
            if time.monotonic() >= deadline:
                break
            thread = threading.Thread(target=waiter, daemon=True)
            try:
                thread.start()
            except RuntimeError:
                result['creation_rejected'] = True
                break
            threads.append(thread)
        result['peak'] = int(read(cgroup / 'pids.current').strip())
        result['event_delta'] = counter('pids.events', 'max') - before
    finally:
        release.set()
        for thread in threads:
            thread.join(max(0, deadline + 0.5 - time.monotonic()))
    recovery_deadline = time.monotonic() + 0.5
    while time.monotonic() < recovery_deadline:
        if int(read(cgroup / 'pids.current').strip()) == baseline:
            result['recovered'] = not any(thread.is_alive() for thread in threads)
            break
        time.sleep(0.01)
    return result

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
    # Measure PID capacity before CPU workers can inflate the initial task
    # count. A transient extra task would consume the one rejection attempt.
    'pid_behavior': pid_behavior(),
    'cpu_behavior': cpu_behavior(),
    'mounts': mounts,
    'root_write': denied_write('/var/tmp'),
    'workspace_write': denied_write('/workspace'),
    'tmp_round_trip': tmp_round_trip(),
    'tmp_bytes': os.statvfs('/tmp').f_frsize * os.statvfs('/tmp').f_blocks,
    'shm_bytes': os.statvfs('/dev/shm').f_frsize * os.statvfs('/dev/shm').f_blocks,
}
print(json.dumps(result, sort_keys=True, separators=(',', ':')))
"""
