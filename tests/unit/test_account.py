"""The account validator (verify_token) against the mock's /user/tokens/verify,
and the API base override file."""
import pytest

import cloudflare_collector as cc


def verify_calls(mock):
    return [r for r in mock.requests() if r["path"] == "/client/v4/user/tokens/verify"]


def test_active_token_is_accepted(mock):
    assert cc.verify_token("cftokACTIVE0123456789abcdef", mock.base) is None
    assert [c["auth_ok"] for c in verify_calls(mock)] == [True]


def test_rejected_token_is_refused_without_echoing_it(mock):
    bad = "notavalidtoken0123456789"
    msg = cc.verify_token(bad, mock.base)
    assert msg and "Invalid API Token" in msg
    assert bad not in msg
    assert [c["auth_ok"] for c in verify_calls(mock)] == [False]


def test_inactive_token_is_refused(mock, monkeypatch):
    monkeypatch.setattr(cc.CloudflareClient, "verify", lambda self: "disabled")
    assert "not active" in cc.verify_token("cftokDISABLED0123456789", mock.base)


def test_unreachable_api_is_refused():
    msg = cc.verify_token("cftokANY0123456789abcdef", "http://127.0.0.1:9/client/v4")
    assert msg and msg.startswith("Cloudflare did not accept the token")


def test_empty_token_is_refused(mock):
    assert cc.verify_token("", mock.base)
    assert verify_calls(mock) == []


# ---- local/cloudflare_api_base ----
@pytest.fixture
def app(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "local").mkdir()
    return tmp_path


def test_no_override_means_the_real_api(app):
    assert cc.api_base(str(app / "bin")) == "https://api.cloudflare.com/client/v4"


@pytest.mark.parametrize("value", ["http://mock:8080", "https://gw.example/\n", "http://127.0.0.1:8080/"])
def test_http_and_https_overrides_are_used(app, value):
    (app / "local" / "cloudflare_api_base").write_text(value)
    assert cc.api_base(str(app / "bin")) == value.strip().rstrip("/") + "/client/v4"


@pytest.mark.parametrize("value", ["file:///etc/passwd", "ftp://mock/", "mock:8080", "javascript:alert(1)",
                                   "http://"])
def test_other_schemes_are_refused(app, value):
    (app / "local" / "cloudflare_api_base").write_text(value)
    with pytest.raises(cc.CloudflareError):
        cc.api_base(str(app / "bin"))
