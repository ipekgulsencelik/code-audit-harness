"""Fixed finite synthetic timeout fixture; no audited code or external I/O."""
TIMEOUT_CODE = """import signal
import time

def terminated(signum, frame):
    raise SystemExit(42)

signal.signal(signal.SIGTERM, terminated)
# Finite even if the host fails to terminate the fixture.
time.sleep(30)
raise SystemExit(4)
"""
