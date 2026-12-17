"""Unit tests: no Splunk. The collector is imported from package/bin and the
mock Cloudflare from docker/mock (the same mock the integration job runs),
started in-process on a free port."""
import importlib.util
import json
import sys
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "package" / "bin"
MOCK = ROOT / "docker" / "mock" / "mock_cloudflare.py"
sys.path.insert(0, str(BIN))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mock_cloudflare = _load("mock_cloudflare", MOCK)


class Mock:
    def __init__(self, server):
        self.server = server
        self.origin = "http://127.0.0.1:%d" % server.server_address[1]
        self.base = self.origin + "/client/v4"

    def get(self, path):
        with urllib.request.urlopen(self.origin + path, timeout=10) as r:
            return json.load(r)

    def reset(self):
        urllib.request.urlopen(urllib.request.Request(self.origin + "/_mock/reset", data=b"", method="POST"),
                               timeout=10).close()

    def served(self, zone=None, dataset=None):
        return [r for r in self.get("/_mock/served")
                if (zone is None or r["zone"] == zone) and (dataset is None or r["dataset"] == dataset)]

    def requests(self):
        return self.get("/_mock/requests")


@pytest.fixture(scope="session")
def _mock_server():
    srv = mock_cloudflare.start_server()
    yield srv
    srv.shutdown()


@pytest.fixture
def mock(_mock_server):
    m = Mock(_mock_server)
    m.reset()
    return m
