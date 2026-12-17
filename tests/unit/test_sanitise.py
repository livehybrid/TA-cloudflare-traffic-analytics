"""Path sanitising, the user's include and exclude regexes, and top-N with (other)."""
import re

import pytest

import cloudflare_sanitise as cs

RESET_TOKEN = "Qm9vbGVhbi1zZWNyZXQtdG9rZW4tZm9yLXRlc3Rp_x9"  # 43-character base64url, as on 16 Dec
assert len(RESET_TOKEN) == 43


@pytest.mark.parametrize("raw,clean", [
    # The real shapes from 16 Dec 2026
    ("/claim/4edgcmxy9m", "/claim/:id"),
    ("/reset/" + RESET_TOKEN, "/reset/:id"),
    ("/invite/" + RESET_TOKEN, "/invite/:id"),
    # Query strings, fragments and ;parameters are dropped
    ("/x?token=abc", "/x"),
    ("/page#section-2", "/page"),
    ("/a;jsessionid=0123ABC/b", "/a/b"),
    ("/a%3Ftoken%3Dabc", "/a"),
    # Identifier shapes
    ("/orders/3f2b8c9e-1d4a-4b6f-9e2a-7c5d1e0f8a9b/receipt", "/orders/:id/receipt"),
    ("/p/deadbeef", "/p/:id"),
    ("/inv/1234567", "/inv/:id"),
    ("/u/someone@example.com", "/u/:id"),
    ("/k/abcdEFGH1234ijkl5678", "/k/:id"),
    ("/s/ab12cd34", "/s/:id"),
    ("/p/4edgcmxy9m", "/p/:id"),  # a claim code outside /claim/: only the letters+digits rule catches it
    ("/t/ThisIsALongMixedCaseTokenWithNoDigits", "/t/:id"),
    # Every segment after a sensitive one
    ("/verify/abc/def", "/verify/:id/:id"),
    ("/f/anything", "/f/:id"),
    ("/c/anything", "/c/:id"),
    ("/magic/x", "/magic/:id"),
    ("/unsubscribe/news", "/unsubscribe/:id"),
    # Repeated slashes
    ("//a///b", "/a/b"),
    ("", "/"),
    (None, "/"),
])
def test_sanitise(raw, clean):
    assert cs.sanitise_path(raw) == clean


@pytest.mark.parametrize("benign", [
    "/sky/whats-flying-over-my-house",
    "/blog/2026/12/winter-sowing",
    "/shop/cart",
    "/",
    "/about-us/",
])
def test_benign_paths_survive(benign):
    assert cs.sanitise_path(benign) == benign


def test_strict_on_purpose_slugs_that_mix_letters_and_digits_are_masked():
    # The brief's rule (8+ characters mixing letters and digits) cannot tell a slug from a claim code,
    # so it errs on the side of privacy. Documented in the README.
    assert cs.sanitise_path("/products/greenhouse-8x6") == "/products/:id"


def test_nothing_secret_survives_anywhere_in_the_output():
    planted = ["4edgcmxy9m", RESET_TOKEN, "token=abc", "3f2b8c9e", "someone@example.com"]
    paths = ["/claim/4edgcmxy9m", "/reset/" + RESET_TOKEN, "/x?token=abc",
             "/orders/3f2b8c9e-1d4a-4b6f-9e2a-7c5d1e0f8a9b", "/u/someone@example.com",
             "/deep/claim/4edgcmxy9m/more", "/a/b/" + RESET_TOKEN]
    out = " ".join(cs.sanitise_path(p) for p in paths)
    for p in planted:
        assert p not in out


# ---- The user's regexes only narrow ----
def test_include_and_exclude():
    inc, exc = cs.compile_filter(r"^/blog/"), cs.compile_filter(r"/drafts/")
    assert cs.path_kept("/blog/post", inc, exc)
    assert not cs.path_kept("/shop/cart", inc, exc)
    assert not cs.path_kept("/blog/drafts/x", inc, exc)
    assert cs.path_kept("/anything", None, None)


def test_a_regex_cannot_readmit_a_masked_value():
    # A user include regex that names the token keeps nothing: the filter sees ":id", never the token.
    inc = cs.compile_filter(r"4edgcmxy9m|" + re.escape(RESET_TOKEN))
    for raw in ("/claim/4edgcmxy9m", "/reset/" + RESET_TOKEN):
        clean = cs.sanitise_path(raw)
        assert not cs.path_kept(clean, inc, None)
        assert "4edgcmxy9m" not in clean and RESET_TOKEN not in clean


def test_bad_regex_is_a_clear_error():
    with pytest.raises(ValueError, match="not a valid regular expression"):
        cs.compile_filter("(")


# ---- top N ----
def test_top_n_keeps_the_largest_and_sums_the_rest():
    rows = [{"path": "/%d" % i, "requests": i, "visits": 1} for i in range(1, 11)]
    out = cs.top_n(rows, 3, numeric=["requests", "visits"])
    assert [r["path"] for r in out] == ["/10", "/9", "/8", cs.OTHER]
    assert out[-1]["requests"] == sum(range(1, 8)) and out[-1]["visits"] == 7
    assert sum(r["requests"] for r in out) == sum(range(1, 11))


def test_top_n_other_includes_what_the_query_did_not_return():
    rows = [{"path": "/a", "requests": 5}, {"path": "/b", "requests": 3}]
    out = cs.top_n(rows, 5, numeric=["requests"], totals={"requests": 20})
    assert out[-1] == {"path": cs.OTHER, "requests": 12}


def test_top_n_without_a_remainder_adds_no_other():
    rows = [{"path": "/a", "requests": 5}]
    assert cs.top_n(rows, 5, numeric=["requests"], totals={"requests": 5}) == rows
