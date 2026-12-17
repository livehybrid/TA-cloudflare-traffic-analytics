"""Path sanitising, user path filters and top-N for the path and Web Analytics sets.

Every request path and referrer path passes through sanitise_path() before it
is stored, so identifiers and secrets in URLs never reach Splunk:

- the query string, the fragment and any ;parameters are dropped;
- repeated slashes are collapsed and percent-encoding is decoded first, so an
  encoded token is judged by what it decodes to;
- a segment becomes ":id" when it looks like an identifier or a token: a UUID,
  8+ hex characters, 6+ digits in a row, an email address, 8+ characters that
  mix letters and digits (claim codes such as 4edgcmxy9m, base64url and hex
  tokens), or 20+ characters of mixed case with no separator;
- every segment after a segment named reset, invite, claim, token, verify,
  confirm, auth, magic, unsubscribe, f or c becomes ":id", whatever it looks
  like (16 Dec 2026: claim codes and 43-character reset and invite tokens
  were seen in real path data).

The user's include and exclude regexes run on the sanitised path, so they can
only narrow what is kept: a masked segment is already ":id" when they see it.
The code stays Python 3.9 compatible.
"""
import re
from urllib.parse import unquote

MASK = ":id"
OTHER = "(other)"
MAX_LEN = 300
SENSITIVE_PARENTS = {"reset", "invite", "claim", "token", "verify", "confirm", "auth", "magic", "unsubscribe",
                     "f", "c"}

_UUID = re.compile(r"[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}", re.I)
_HEX8 = re.compile(r"^[0-9a-f]{8,}$", re.I)
_DIGITS6 = re.compile(r"\d{6,}")
_EMAIL = re.compile(r"[^@\s]+@[^@\s]+")
_LETTER = re.compile(r"[A-Za-z]")
_DIGIT = re.compile(r"\d")


def _looks_secret(seg):
    if not seg:
        return False
    if _UUID.search(seg) or _HEX8.match(seg) or _DIGITS6.search(seg) or _EMAIL.search(seg):
        return True
    core = re.sub(r"\.[A-Za-z0-9]{1,5}$", "", seg)  # judge "a1b2c3d4e5.pdf" by its name
    if len(core) >= 8 and _LETTER.search(core) and _DIGIT.search(core):
        return True
    if len(core) >= 20 and not re.search(r"[-_.~]", core) and re.search(r"[a-z]", core) and re.search(r"[A-Z]", core):
        return True
    return False


def sanitise_path(path):
    """The path with secrets masked, or "/" for an empty one. Never returns a query or fragment."""
    if path is None:
        return "/"
    p = str(path)
    for cut in ("?", "#"):
        if cut in p:
            p = p.split(cut, 1)[0]
    try:
        p = unquote(p)
    except Exception:
        pass
    for cut in ("?", "#"):  # an encoded ? or # decodes into one
        if cut in p:
            p = p.split(cut, 1)[0]
    segments = [s.split(";", 1)[0] for s in p.split("/")]
    out = []
    after_sensitive = False
    for seg in segments:
        if seg == "":
            continue
        if after_sensitive or _looks_secret(seg):
            out.append(MASK)
        else:
            out.append(seg)
        if seg.lower() in SENSITIVE_PARENTS:
            after_sensitive = True
    clean = "/" + "/".join(out)
    if p.endswith("/") and clean != "/":
        clean += "/"
    return clean[:MAX_LEN]


def compile_filter(pattern):
    """A compiled regex, or None for an empty pattern. Raises ValueError with a readable message."""
    pattern = (pattern or "").strip()
    if not pattern:
        return None
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError("not a valid regular expression: %s" % exc)


def path_kept(clean_path, include=None, exclude=None):
    """Whether a SANITISED path is kept on its own row. The filters never see the raw path."""
    if include is not None and not include.search(clean_path):
        return False
    if exclude is not None and exclude.search(clean_path):
        return False
    return True


def top_n(rows, n, key="requests", label="path", totals=None, numeric=None):
    """The n largest rows by key; the rest summed into one row labelled (other).

    rows: dicts with label and numeric fields. totals: the period's full counts
    (they may include rows the query never returned); (other) then also holds
    whatever the returned rows do not account for. Returns a new list.
    """
    numeric = numeric or [k for k in (rows[0] if rows else {}) if k != label and isinstance(rows[0][k], (int, float))]
    ranked = sorted(rows, key=lambda r: (-r.get(key, 0), str(r.get(label))))
    kept = [r for r in ranked if r.get(label) != OTHER][:max(0, n)]
    kept_ids = set(id(r) for r in kept)
    rest = [r for r in ranked if id(r) not in kept_ids]
    other = {label: OTHER}
    for k in numeric:
        other[k] = sum(r.get(k, 0) or 0 for r in rest)
    if totals:
        for k, total in totals.items():
            if k in numeric:
                accounted = sum(r.get(k, 0) or 0 for r in rows)
                other[k] += max(0, (total or 0) - accounted)
    if any(other.get(k) for k in numeric):
        kept.append(other)
    return kept
