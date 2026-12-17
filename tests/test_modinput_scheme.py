"""The packaged input script emits its scheme under Splunk's own Python, which
proves the vendored libraries import inside the container. Needs `docker exec`,
so it skips when SPLUNK_CONTAINER is not reachable."""
from __future__ import annotations

import shutil

import pytest

from conftest import CONTAINER, docker_exec

APP = "TA-cloudflare-traffic-analytics"


def _container_reachable():
    if not shutil.which("docker"):
        return False
    return docker_exec("true", timeout=15)[0] == 0


pytestmark = pytest.mark.skipif(not _container_reachable(), reason=f"container {CONTAINER!r} not reachable")


def test_script_emits_scheme(splunk):
    rc, out, err = docker_exec("/opt/splunk/bin/splunk", "cmd", "python",
                               f"/opt/splunk/etc/apps/{APP}/bin/cloudflare_traffic.py", "--scheme")
    assert rc == 0, f"--scheme exited {rc}\nSTDOUT:\n{out}\nSTDERR:\n{err}"
    assert "<scheme>" in out and "cloudflare_traffic" in out, out
