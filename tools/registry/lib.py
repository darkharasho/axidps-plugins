"""Registry rules shared by CI and the owner's tools. Mirrors axidps's crates/axidps-plugins:
sign.rs (canonical JSON, signatures), tree.rs (tree hash), keys.rs (key ids), trust.rs (signed
object shapes), manifest.rs, hotkey.rs and install.rs (package rules). Standard library plus the openssl
CLI only. A private key only ever goes to openssl on stdin."""

import base64
import hashlib
import io
import json
import math
import os
import re
import subprocess
import tempfile
import unicodedata
import zipfile

MANIFEST_FILE = "axidps-plugin.json"
MAX_UNPACKED = 5 * 1024 * 1024
MAX_FILES = 500
MAX_MANIFEST_BYTES = 64 * 1024
# The overlay downloads at most this many bytes of a package zip.
ZIP_CAP = MAX_UNPACKED + 1024 * 1024
# manifest.rs api rules (lib.rs MAX_API = 2): api 2 adds theme packs (`themes`, `fonts`).
SUPPORTED_API = {1, 2}
INDEX_PREFIX = b"axidps-index-v1\n"
KINDS = ("approval", "pass", "revoked", "standing")
REGISTRY = "darkharasho/axidps-plugins"
PACKAGE_PREFIX = f"https://github.com/{REGISTRY}/releases/download/"
# The names a window or listing `icon` may take: the old glyph names, and the Lucide icons axidps 1.1+
# draws (axidps docs/plugins/icons.md; `tools/lucide-icons --list` in the axidps repo). Older
# clients show a plug for a name they don't know.
GLYPHS = ("chart", "users", "shield", "swords", "activity", "x", "grid", "layers", "sliders",
          "plug", "download", "columns", "plus")
LUCIDE = (
    "activity", "alarm-clock", "alert-triangle", "anchor", "arrow-down-circle", "arrow-up-down",
    "axe", "backpack", "badge-check", "bar-chart-2", "bar-chart-3", "bell", "bell-ring", "book",
    "book-open", "bookmark", "bot", "box", "brain", "bug", "calculator", "calendar",
    "calendar-clock", "camera", "castle", "check", "check-circle-2", "chevron-down", "chevron-left",
    "chevron-right", "chevrons-up-down", "circle-dot", "clipboard-list", "clock", "code", "coins",
    "columns-3", "compass", "contact", "copy", "cpu", "crosshair", "crown", "dice-5", "download",
    "droplet", "external-link", "eye", "eye-off", "file-plus-2", "film", "filter", "flag", "flame",
    "flask-conical", "footprints", "gamepad-2", "gauge", "gem", "gift", "globe", "graduation-cap",
    "grip-vertical", "hammer", "hand", "handshake", "hash", "headphones", "heart", "heart-pulse",
    "help-circle", "history", "home", "hourglass", "image", "info", "joystick", "key-round",
    "keyboard", "layers", "layout-dashboard", "layout-grid", "lightbulb", "line-chart", "link",
    "list", "list-checks", "loader-2", "lock", "mail", "map", "map-pin", "maximize-2", "medal",
    "megaphone", "message-circle", "message-square", "mic", "minus", "minus-circle", "moon",
    "mountain", "mouse-pointer", "mouse-pointer-2", "move", "music", "navigation", "notebook-pen",
    "package", "package-check", "paintbrush", "palette", "pen-tool", "percent", "pickaxe",
    "picture-in-picture-2", "pie-chart", "plane", "plug", "plus", "plus-circle", "puzzle", "radar",
    "radio", "refresh-cw", "repeat", "rocket", "rotate-ccw", "satellite", "scan-face", "scissors",
    "scroll", "search", "search-x", "settings", "share-2", "shield", "shield-alert", "shield-check",
    "shield-half", "ship", "shopping-bag", "shopping-cart", "shuffle", "siren", "skull",
    "sliders-horizontal", "snowflake", "sparkles", "star", "store", "sun", "sword", "swords",
    "table-2", "tag", "target", "telescope", "tent", "terminal", "timer", "trash-2", "trees",
    "trending-up", "trophy", "unlock", "user", "user-check", "user-plus", "user-round", "users",
    "video", "volume-1", "volume-2", "wallet", "wand-2", "wifi", "wind", "wrench", "x", "x-circle",
    "zap",
)
ICONS = GLYPHS + tuple(n for n in LUCIDE if n not in GLYPHS)
BASIC = ("fight", "squad", "game", "wvw")
# gw2api is basic in axidps 1.0.25 and later, but stays here while clients up to 1.0.24 are around:
# they load a gw2api plugin only with an approval for it. Granting it is harmless to newer ones.
# fight-live (axidps 1.5.0 and later): the fight feed as it happens; plain `fight` comes 3 s late.
DEEPER = ("fight-live", "world", "position", "enemies", "textures", "combat", "logs", "build", "gw2api", "files")
PRIVILEGED = ("outline",)
# Deeper permissions no axidps release has an API for yet. A manifest may name them, but no
# entry may list them in `elevated` and no approval or pass may grant them: a grant would
# unlock nothing, and the API that ships later is what the review has to judge.
RESERVED = ()
MAX_HOTKEYS = 8
# manifest.rs SUMMARY_MAX: the hub sidebar's one-line summary.
SUMMARY_MAX = 40
MAX_CHANNELS = 8
# The GW2 API's permissions, the ones a manifest's `gw2api` may list.
GW2API_SCOPES = ("account", "builds", "characters", "guilds", "inventories", "progression", "pvp",
                 "tradingpost", "unlocks", "wallet", "wvw")
U64_MAX = 2**64 - 1

_SPKI = bytes.fromhex("302a300506032b6570032100")
_SEMVER = re.compile(
    r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?", re.ASCII)
_LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}", re.ASCII)
_REPO = re.compile(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}", re.ASCII)
_NAME = re.compile(r"[A-Za-z0-9._+-]{1,100}", re.ASCII)
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}", re.ASCII)
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)


# ---------------------------------------------------------------- canonical JSON, hashes

def canonical(v):
    """sign.rs `canonical`: sorted keys, no whitespace, printable ASCII strings, integers in
    0..=u64::MAX. Anything else raises ValueError."""
    out = []
    _write(v, out)
    return "".join(out)


def _write(v, out):
    if v is None:
        out.append("null")
    elif isinstance(v, bool):  # before int: bool is an int in Python
        out.append("true" if v else "false")
    elif isinstance(v, int):
        if not 0 <= v <= U64_MAX:
            raise ValueError(f"canonical JSON: {v} isn't a non-negative integer")
        out.append(str(v))
    elif isinstance(v, str):
        _write_str(v, out)
    elif isinstance(v, list):
        out.append("[")
        for i, x in enumerate(v):
            if i:
                out.append(",")
            _write(x, out)
        out.append("]")
    elif isinstance(v, dict):
        if not all(isinstance(k, str) for k in v):
            raise ValueError("canonical JSON: keys must be strings")
        out.append("{")
        for i, k in enumerate(sorted(v, key=lambda k: k.encode("utf-8", "surrogatepass"))):
            if i:
                out.append(",")
            _write_str(k, out)
            out.append(":")
            _write(v[k], out)
        out.append("}")
    else:
        raise ValueError(f"canonical JSON: {type(v).__name__} isn't allowed")


def _write_str(s, out):
    bad = next((c for c in s if not " " <= c <= "~"), None)
    if bad is not None:
        raise ValueError(f"canonical JSON: {bad!r} isn't printable ASCII")
    out.append('"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"')


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def tree_hash(files):
    """tree.rs `hash_files`: SHA-256 over `path NUL size NUL bytes`, sorted by path bytes."""
    h = hashlib.sha256()
    for path, data in sorted(files, key=lambda f: f[0].encode()):
        h.update(path.encode() + b"\0" + str(len(data)).encode() + b"\0")
        h.update(data)
    return h.hexdigest()


# ---------------------------------------------------------------- keys and signatures

def _b64(s, size):
    """Strict standard base64 of exactly `size` bytes (as Rust's STANDARD decodes), else None."""
    if not isinstance(s, str):
        return None
    try:
        raw = base64.b64decode(s, validate=True)
    except ValueError:
        return None
    if len(raw) != size or base64.b64encode(raw).decode() != s:
        return None
    return raw


def raw_public(pub_pem):
    """The 32-byte key inside an Ed25519 public key PEM."""
    text = pub_pem.decode() if isinstance(pub_pem, bytes) else pub_pem
    body = "".join(l for l in text.strip().splitlines() if not l.startswith("-----"))
    der = base64.b64decode(body)
    if len(der) != 44 or not der.startswith(_SPKI):
        raise ValueError("not an Ed25519 public key")
    return der[12:]


def pem_of_raw(raw):
    return (b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(_SPKI + raw)
            + b"\n-----END PUBLIC KEY-----\n")


def key_id(pub_pem):
    """keys.rs: lowercase hex of the first 8 bytes of SHA-256 of the 32-byte public key."""
    return hashlib.sha256(raw_public(pub_pem)).hexdigest()[:16]


def _id_of_raw(raw):
    return hashlib.sha256(raw).hexdigest()[:16]


def public_pem(key_pem):
    """The public half of a private key PEM (bytes), via openssl with the key on stdin."""
    r = subprocess.run(["openssl", "pkey", "-in", "/dev/stdin", "-pubout"], input=key_pem,
                       capture_output=True, check=False)
    if r.returncode != 0:
        raise ValueError("openssl couldn't read the private key")
    return r.stdout


def sign_bytes(prefix, data, key_pem):
    """Standard base64 Ed25519 signature over `prefix + data`; the key goes in on stdin."""
    with tempfile.TemporaryDirectory() as d:
        msg = os.path.join(d, "msg")
        with open(msg, "wb") as f:
            f.write(prefix + data)
        r = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", "/dev/stdin",
                            "-in", msg], input=key_pem, capture_output=True, check=False)
    if r.returncode != 0 or len(r.stdout) != 64:
        raise ValueError("openssl couldn't sign")
    return base64.b64encode(r.stdout).decode()


def verify_bytes(prefix, data, sig_b64, keys):
    """True if `sig_b64` is a signature over `prefix + data` by any of `keys` (32-byte raw)."""
    sig = _b64(sig_b64, 64)
    if sig is None:
        return False
    with tempfile.TemporaryDirectory() as d:
        sig_path, msg = os.path.join(d, "sig"), os.path.join(d, "msg")
        with open(sig_path, "wb") as f:
            f.write(sig)
        with open(msg, "wb") as f:
            f.write(prefix + data)
        for i, k in enumerate(keys):
            pub = os.path.join(d, f"pub{i}.pem")
            with open(pub, "wb") as f:
                f.write(pem_of_raw(k))
            r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub,
                                "-rawin", "-in", msg, "-sigfile", sig_path],
                               capture_output=True, check=False)
            if r.returncode == 0:
                return True
    return False


def _message(kind, obj):
    if kind not in KINDS:
        raise ValueError(f"unknown kind {kind}")
    body = {k: v for k, v in obj.items() if k != "sig"}
    return f"axidps-{kind}-v1\n".encode(), canonical(body).encode()


def sign(kind, obj, key_pem):
    """`obj` with `approver` (the key's id) and `sig` over `axidps-<kind>-v1\\n` + canonical."""
    body = {k: v for k, v in obj.items() if k not in ("sig", "approver")}
    body["approver"] = key_id(public_pem(key_pem))
    prefix, data = _message(kind, body)
    return dict(body, sig=sign_bytes(prefix, data, key_pem))


def verify(kind, obj, keys):
    """sign.rs `verify_object`: `sig` checks out under a trusted key whose id is `approver`."""
    if not isinstance(obj, dict) or not isinstance(obj.get("sig"), str):
        return False
    approver = obj.get("approver")
    trusted = [k for k in keys if _id_of_raw(k) == approver]
    if not trusted:
        return False
    try:
        prefix, data = _message(kind, obj)
    except ValueError:
        return False
    return verify_bytes(prefix, data, obj["sig"], trusted)


def load_approvers(path):
    """`keys/approvers.txt`: one standard-base64 32-byte public key per line; `#` comments."""
    keys = []
    with open(path, encoding="ascii") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                raw = _b64(line, 32)
                if raw is None:
                    raise ValueError(f"{path}: {line!r} isn't a base64 32-byte key")
                keys.append(raw)
    return keys


# ---------------------------------------------------------------- signed object shapes

def _need(o, f, kind, out):
    if not isinstance(o.get(f), kind) or (kind is int and isinstance(o.get(f), bool)):
        out.append(f"{f}: not a {kind.__name__}")
        return False
    return True


def _strings(o, f, out):
    v = o.get(f)
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        out.append(f"{f}: not a list of strings")


def _entries(o, f, fields, out):
    v = o.get(f, [])
    if not isinstance(v, list) or not all(isinstance(e, dict) for e in v):
        out.append(f"{f}: not a list of objects")
        return
    for i, e in enumerate(v):
        for name in fields:
            if name == "key":
                if _b64(e.get("key"), 32) is None:
                    out.append(f"{f}[{i}].key: not a base64 32-byte key")
            elif not isinstance(e.get(name), str):
                out.append(f"{f}[{i}].{name}: not a string")


def shape_problems(kind, o):
    """The fields trust.rs needs for an approval, pass, revoked or standing object, as it parses them."""
    out = []
    if not isinstance(o, dict):
        return ["not an object"]
    if kind == "approval":
        for f in ("id", "version", "tree"):
            _need(o, f, str, out)
        _need(o, "verified", bool, out)
        _strings(o, "grant", out)
    elif kind == "pass":
        for f in ("login", "expires"):
            _need(o, f, str, out)
        if isinstance(o.get("expires"), str) and not _DATE.fullmatch(o["expires"]):
            out.append("expires: not YYYY-MM-DD")
        _strings(o, "ids", out)
        _strings(o, "grant", out)
        if _b64(o.get("key"), 32) is None:
            out.append("key: not a base64 32-byte key")
    elif kind == "revoked":
        if _need(o, "seq", int, out) and not 0 <= o["seq"] <= U64_MAX:
            out.append("seq: not a number")
        _entries(o, "versions", ("id", "version", "tree", "reason"), out)
        _entries(o, "verifications", ("id", "version", "reason"), out)
        _entries(o, "ids", ("id", "reason"), out)
        _entries(o, "passes", ("login", "key", "reason"), out)
        _entries(o, "standing", ("id", "sig", "reason"), out)
    elif kind == "standing":
        for f in ("id", "signed"):
            _need(o, f, str, out)
        _strings(o, "grant", out)
    else:
        out.append(f"unknown kind {kind}")
    return out


# ---------------------------------------------------------------- names and manifests

def valid_id(s):
    return isinstance(s, str) and 3 <= len(s) <= 48 and re.fullmatch(r"[a-z0-9.-]+", s) is not None


def valid_semver(s):
    return isinstance(s, str) and _SEMVER.fullmatch(s) is not None


def semver_key(s):
    """A sort key giving semantic-version precedence (a pre-release sorts before its release;
    build metadata is ignored). `s` must be valid."""
    m = _SEMVER.fullmatch(s)
    pre = m.group(4)
    ids = () if pre is None else tuple(
        (0, int(x), "") if x.isdigit() else (1, 0, x) for x in pre.split("."))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre is None, ids)


def valid_login(s):
    return isinstance(s, str) and _LOGIN.fullmatch(s) is not None


def deeper(permissions):
    return [p for p in permissions if p in DEEPER]


_LOCAL_TLDS = ("localhost", "local", "lan", "internal", "home.arpa")


def valid_host(s):
    """manifest.rs `valid_host`: a public host name, optional leading `*.`."""
    h = s[2:] if s.startswith("*.") else s
    labels = h.split(".")
    last = labels[-1].lower()
    numeric = (last.isascii() and last.isdigit()) or last == "" or (
        last.startswith("0x") and all(c in "0123456789abcdef" for c in last[2:]))
    lower = h.lower()
    local = any(lower == t or lower.endswith("." + t) for t in _LOCAL_TLDS)
    return (h != "" and len(h) <= 253 and len(labels) >= 2 and not numeric and not local
            and all(l and len(l) <= 63 and not l.startswith("-") and not l.endswith("-")
                    and re.fullmatch(r"[A-Za-z0-9-]+", l) for l in labels))


def _valid_window_id(s):
    return s != "" and re.fullmatch(r"[a-z0-9-]+", s) is not None


def _valid_entry(s):
    return (s != "" and not s.startswith("/") and not any(c in s for c in "\0\\:")
            and all(c not in ("", ".", "..") for c in s.split("/"))
            and s.split("/")[0] != "_sdk")


def _percent_decode(s):
    """serve.rs `percent_decode`: `%XX` decoded, other bytes kept; None if not UTF-8."""
    b = s.encode()
    out = bytearray()
    i = 0
    while i < len(b):
        h = b[i + 1:i + 3]
        if b[i] == 0x25 and len(h) == 2 and all(c in b"0123456789abcdefABCDEF" for c in h):
            out.append(int(h, 16))
            i += 3
        else:
            out.append(b[i])
            i += 1
    try:
        return out.decode()
    except UnicodeDecodeError:
        return None


def _resolves(entry, files):
    """serve.rs `resolve`, against in-memory files: the entry names one of them."""
    rel = _percent_decode(entry)
    if (rel is None or rel == "" or "\0" in rel or "\\" in rel or rel.startswith("/")
            or ".." in rel.split("/") or rel.endswith("/")):
        return False
    return "/".join(c for c in rel.split("/") if c not in ("", ".")) in files


def _str_field(o, k, ctx, out):
    v = o.get(k)
    if isinstance(v, str) and v.strip():
        return v
    if isinstance(v, str):
        out.append(f"{ctx}{k}: must not be empty")
    elif k in o:
        out.append(f"{ctx}{k}: must be a string")
    else:
        out.append(f"{ctx}{k}: missing")
    return None


def _str_list(o, k, out):
    v = o.get(k)
    if v is None and k not in o:
        return []
    if not isinstance(v, list):
        out.append(f"{k}: must be a list")
        return []
    if not all(isinstance(x, str) for x in v):
        out.append(f"{k}: entries must be strings")
    return [x for x in v if isinstance(x, str)]


def _no_constants(name):
    raise ValueError(f"{name} isn't JSON")


def manifest_problems(data, files):
    """manifest.rs `problems` plus `axidps plugin check`'s missing-entry lines. `files` holds
    the package's file paths. Returns (manifest or None, problems)."""
    if len(data) > MAX_MANIFEST_BYTES:
        return None, [f"manifest: {len(data)} bytes, at most {MAX_MANIFEST_BYTES}"]
    try:
        o = json.loads(data.decode("utf-8"), parse_constant=_no_constants)
    except ValueError as e:
        return None, [f"manifest: not valid JSON ({e})"]
    if not isinstance(o, dict):
        return None, ["manifest: must be a JSON object"]
    out = []
    mid = _str_field(o, "id", "", out)
    if mid is not None and not valid_id(mid):
        out.append(f'id: "{mid}" must be 3-48 characters of a-z 0-9 . -')
    name = _str_field(o, "name", "", out)
    version = _str_field(o, "version", "", out)
    if version is not None and not valid_semver(version):
        out.append(f'version: "{version}" is not a semantic version (like 1.0.0)')
    author = o.get("author", "")
    if not isinstance(author, str):
        out.append("author: must be a string")
        author = ""
    summary = o.get("summary", "")
    if not isinstance(summary, str):
        out.append("summary: must be a string")
    elif len(summary.strip()) > SUMMARY_MAX:
        out.append(f"summary: at most {SUMMARY_MAX} characters")
    api, newer_api = 0, False
    a = o.get("api")
    if "api" not in o:
        out.append("api: missing")
    elif isinstance(a, bool) or not isinstance(a, (int, float)):
        out.append("api: must be a number")
    elif isinstance(a, float) or not 0 <= a <= 2**32 - 1:
        out.append("api: must be a whole number")
    else:
        api, newer_api = a, a not in SUPPORTED_API
    permissions = _str_list(o, "permissions", out)
    for p in permissions:
        if p in PRIVILEGED:
            out.append(f'permissions: "{p}" is only for plugins built into axidps')
        elif p not in BASIC and p not in DEEPER:
            out.append(f'permissions: unknown permission "{p}"')
    network = _str_list(o, "network", out)
    for n in network:
        if not valid_host(n):
            out.append(f'network: "{n}" must be a public host name like api.example.com '
                       "(HTTPS only, no scheme, port or path; not an IP address, localhost "
                       "or a local-network name)")
    cursors = _cursors(o, out)
    themes = _content_list(o, "themes", api, MAX_THEMES, (".json",), out)
    fonts = _content_list(o, "fonts", api, MAX_FONTS, (".woff2", ".ttf"), out)
    windows = []
    w = o.get("windows")
    if "windows" not in o:
        out.append("windows: missing")
    elif not isinstance(w, list):
        out.append("windows: must be a list")
    else:
        # A cursor or theme pack may have no window of its own.
        if (not w and not cursors and not themes) or len(w) > 4:
            out.append(f"windows: {len(w)} given, {'at least 1' if not w else 'at most 4'}")
        for i, x in enumerate(w):
            win = _window(x, i, out)
            if win is not None:
                if any(y["id"] == win["id"] for y in windows):
                    out.append(f'windows[{i}].id: "{win["id"]}" is used twice')
                windows.append(win)
        if sum(1 for y in windows if y["popup"]) > 1:
            out.append("windows: at most one pop-up window")
    hotkeys = _hotkeys(o, out)
    gw2api = _str_list(o, "gw2api", out)
    for g in gw2api:
        if g not in GW2API_SCOPES:
            out.append(f'gw2api: "{g}" is not a GW2 API permission (one of {", ".join(GW2API_SCOPES)})')
    wants_api = "gw2api" in permissions
    if wants_api and not gw2api:
        out.append('gw2api: the gw2api permission needs the list of GW2 API permissions it uses, '
                   'like ["account"]')
    if not wants_api and gw2api:
        out.append("gw2api: listed without the gw2api permission")
    channels = _str_list(o, "channels", out)
    if len(channels) > MAX_CHANNELS:
        out.append(f"channels: {len(channels)} given, at most {MAX_CHANNELS}")
    for i, c in enumerate(channels):
        if not valid_id(c):
            out.append(f'channels: "{c}" must be 3-48 characters of a-z 0-9 . -')
        elif c in channels[:i]:
            out.append(f'channels: "{c}" is listed twice')
    if any(p == "_sdk" or p.startswith("_sdk/") for p in files):
        out.append('folder: a top-level "_sdk" folder is not allowed (the host serves /_sdk/)')
    if newer_api and out:
        out.insert(0, "needs a newer axidps")
    # `axidps plugin check`: window entries that aren't files, unless already reported.
    if isinstance(w, list):
        for i, x in enumerate(w):
            e = x.get("entry") if isinstance(x, dict) else None
            field = f"windows[{i}].entry"
            if (isinstance(e, str) and not _resolves(e, files)
                    and not any(p.startswith(field + ":") for p in out)):
                out.append(f"{field}: {json.dumps(e)} not found")
    # `axidps plugin check`: listed cursor files that aren't in the package.
    for c in cursors:
        if (_valid_entry(c) and c.lower().endswith((".cur", ".png"))
                and not _resolves(c, files)):
            out.append(f"cursors: {c} not found")
    if out:
        return None, out
    return {"id": mid, "name": name, "version": version, "author": author, "api": api,
            "permissions": permissions, "network": network, "windows": windows,
            "hotkeys": hotkeys, "channels": channels, "gw2api": gw2api,
            "cursors": cursors, "themes": themes, "fonts": fonts}, []


# ---------------------------------------------------------------- theme packs (theme.rs)

# The colour tokens a theme sets, in `ui.js` TOKENS order.
TOKENS = ("bg", "bar", "raise", "raise-hi", "btn", "btn-hi", "line", "line-hi", "text", "title",
          "dim", "faint", "accent", "accent-hi", "accent-line", "accent-soft", "good", "bad", "tip")
# Fonts AxiDPS ships, usable by any theme. `system` is the platform's UI font.
BUNDLED_FONTS = ("IBM Plex Sans", "Fira Code", "Lato", "Cinzel", "system")
THEME_FORMAT = 2
CLASSES = ("guardian", "warrior", "engineer", "ranger", "thief", "elementalist", "mesmer",
           "necromancer", "revenant")
DEFAULT_CLASS = ("#72c1d9", "#ffd166", "#d09c59", "#8cdc82", "#c08f95", "#f68a87", "#b679d5",
                 "#52a76f", "#d16e5a")
FLAT_STRENGTH = 56.0 / 255.0
GLASS_STRENGTH = 85.0 / 255.0
MAX_THEMES = 8
MAX_FONTS = 4
MAX_FONT_BYTES = 512 * 1024
MAX_FONTS_BYTES = 1024 * 1024
MAX_THEME_BYTES = 8 * 1024
TEXT_CONTRAST = 4.5
FAINT_CONTRAST = 3.0
# Class-coloured names on their own class bar (the same hue behind) only have to stand apart.
BAR_NAME_CONTRAST = 3.0
_THEME_KEYS = ("format", "id", "label", "colours", "font", "titleFont", "size", "corners",
               "controlCorners", "border", "rowHeight", "titleHeight", "titleBar", "rows", "caps",
               "bars", "blood", "effects", "titleSpacing", "titleScale", "meName", "nameEdge",
               "look", "barColour", "barOne", "finish", "barStrength", "meBar", "meBarColour",
               "classColours", "names")
_NUMBERS = (("size", 10, 15), ("corners", 0, 16), ("controlCorners", 0, 10), ("border", 0, 2),
            ("rowHeight", 16, 26), ("titleHeight", 22, 40), ("titleSpacing", 0, 0.4),
            ("titleScale", 0.8, 1.4), ("barStrength", 0.2, 1.0))
_BLOOD = ("from", "to", "end", "meFrom", "meTo", "meEnd")
_EFFECTS = ("windowLight", "edgeGlow", "titleSeam", "icons")
_HEX = re.compile(r"#[0-9a-fA-F]{6}", re.ASCII)


def _is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _hex_colour(s):
    return s.lower() if isinstance(s, str) and _HEX.fullmatch(s) else None


def _rgba_colour(s):
    """`rgba(r,g,b,a)`: r, g, b 0-255 and a 0-1, spaces allowed around each part; written back
    without the spaces."""
    if not (s.startswith("rgba(") and s.endswith(")")):
        return None
    parts = [x.strip() for x in s[5:-1].split(",")]
    if len(parts) != 4:
        return None
    r, g, b, a = parts
    for c in (r, g, b):
        if not (1 <= len(c) <= 3 and re.fullmatch(r"[0-9]+", c, re.ASCII)) or int(c) > 255:
            return None
    digits = sum(ch in "0123456789" for ch in a)
    dots = a.count(".")
    if digits == 0 or dots > 1 or digits + dots != len(a) or a.endswith("."):
        return None
    return f"rgba({r},{g},{b},{a})" if 0.0 <= float(a) <= 1.0 else None


def _rgb(h):
    def ch(i):
        try:
            return int(h[i:i + 2], 16)
        except ValueError:
            return 0
    return [ch(1), ch(3), ch(5)]


def _hexs(c):
    return "#{:02x}{:02x}{:02x}".format(*c)


def _luminance(h):
    def lin(c):
        c = c / 255.0
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = _rgb(h)
    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)


def bar_mix(bg, colour, strength):
    """theme.rs `bar_mix`: `colour` mixed over `bg` at `strength` (0-1); the alpha is rounded to
    a whole 0-255 step first. round(x) = floor(x + 0.5). Lower-case `#rrggbb`."""
    a = math.floor(strength * 255.0 + 0.5) / 255.0
    b, c = _rgb(bg), _rgb(colour)
    return _hexs([min(255, max(0, math.floor(b[i] + (c[i] - b[i]) * a + 0.5))) for i in range(3)])


def bright(colour):
    """theme.rs `bright`: your own bar with meBar "bright", each channel lifted 35% of the way to
    white. round(x) = floor(x + 0.5). Lower-case `#rrggbb`."""
    return _hexs([min(255, math.floor(c + (255 - c) * 0.35 + 0.5)) for c in _rgb(colour)])


def contrast(a, b):
    """The WCAG contrast ratio of two `#rrggbb` colours, from 1 to 21."""
    x, y = _luminance(a), _luminance(b)
    return (max(x, y) + 0.05) / (min(x, y) + 0.05)


def blood_from(accent, accent_line):
    """theme.rs `blood_from`: the blood row bar stops of a theme that leaves `blood` out."""
    a, l = _rgb(accent), _rgb(accent_line)

    def rnd(x):
        return min(255, math.floor(x + 0.5))

    def scale(c, k):
        return _hexs([rnd(x * k) for x in c])
    return {"from": scale(l, 0.25), "to": scale(l, 0.8), "end": scale(a, 0.85),
            "meFrom": scale(l, 0.4), "meTo": scale(l, 1.1),
            "meEnd": _hexs([rnd(x + (255 - x) * 0.125) for x in a])}


def font_family(path):
    """The family name of a pack font: its file name without the extension."""
    name = re.split(r"[/\\]", path)[-1]
    i = name.rfind(".")
    return name[:i] if i > 0 else name


def sniff_font(data):
    """What a font file really is, from its first bytes: "woff2", "ttf" or None."""
    head = bytes(data[:4])
    if head == b"wOF2":
        return "woff2"
    if head in (b"\0\1\0\0", b"true"):
        return "ttf"
    return None


def _json_num(x):
    """Whole numbers stay integers in the JSON, so 15 doesn't come out as 15.0."""
    return int(x) if float(x).is_integer() and abs(x) < 1e15 else x


def _clamp(k, v, lo, hi, out, warn):
    if not _is_num(v):
        out.append(f"{k}: must be a number")
        return None
    c = min(max(v, lo), hi)
    if c == v:
        return v
    c = _json_num(c)
    warn.append(f"{k}: {json.dumps(v)} clamped to {json.dumps(c)}")
    return c


def _choice(k, v, choices, out):
    lst = f"{', '.join(choices[:-1])} or {choices[-1]}"
    if isinstance(v, str) and v in choices:
        return v
    out.append(f'{k}: "{v}" must be {lst}' if isinstance(v, str) else f"{k}: must be {lst}")
    return None


def _unknown(o, ctx, known, warn):
    for k in sorted(o):
        if k not in known:
            warn.append(f"{ctx}{k}: not a theme key (ignored)")


def _hex_field(k, v, out):
    if isinstance(v, str):
        h = _hex_colour(v)
        if h is None:
            out.append(f'{k}: "{v}" must be #rrggbb')
        return h
    out.append(f"{k}: must be #rrggbb")
    return None


def _theme_colours(v, out, warn):
    if v is None:
        out.append("colours: missing")
        return None
    if not isinstance(v, dict):
        out.append("colours: must be an object")
        return None
    before = len(out)
    c = {}
    for k in TOKENS:
        s = v.get(k)
        if k not in v:
            out.append(f'colours: missing "{k}"')
        elif isinstance(s, str):
            h = _hex_colour(s)
            if h is not None:
                c[k] = h
            elif k == "accent-soft":
                r = _rgba_colour(s)
                if r is None:
                    out.append(f'colours.{k}: "{s}" must be #rrggbb or rgba(r,g,b,a)')
                else:
                    c[k] = r
            else:
                out.append(f'colours.{k}: "{s}" must be #rrggbb')
        else:
            out.append(f"colours.{k}: must be a string")
    _unknown(v, "colours.", TOKENS, warn)
    return c if len(out) == before else None


def _theme_blood(v, out, warn):
    if not isinstance(v, dict):
        out.append("blood: must be an object")
        return None
    before = len(out)
    b = {}
    for k in _BLOOD:
        if k not in v:
            out.append(f'blood: missing "{k}"')
        else:
            h = _hex_field(f"blood.{k}", v[k], out)
            if h is not None:
                b[k] = h
    _unknown(v, "blood.", _BLOOD, warn)
    return b if len(out) == before else None


def _theme_effects(v, fmt, out, warn):
    if not isinstance(v, dict):
        out.append("effects: must be an object")
        return None
    e = {}
    if "windowLight" in v:
        h = _hex_field("effects.windowLight", v["windowLight"], out)
        if h is not None:
            e["windowLight"] = h
    for k, mx in (("edgeGlow", 3), ("titleSeam", 2)):
        if k not in v:
            continue
        a = v[k]
        lst = None
        if isinstance(a, list) and 1 <= len(a) <= mx:
            cs = [_hex_colour(x) for x in a]
            lst = None if None in cs else cs
        if lst is None:
            out.append(f"effects.{k}: must be 1-{mx} #rrggbb colours")
        else:
            e[k] = lst
    if "icons" in v:
        if fmt == 1 and v["icons"] == "hidden":
            out.append('effects.icons: "hidden" needs "format": 2')
        else:
            lst = ("colour", "bleach", "hidden") if fmt == 2 else ("colour", "bleach")
            s = _choice("effects.icons", v["icons"], lst, out)
            if s is not None:
                e["icons"] = s
    _unknown(v, "effects.", _EFFECTS, warn)
    return e


def _theme_look(v, out, warn):
    if not isinstance(v, dict):
        out.append("look: must be an object")
        return None
    lk = {}
    if "opacity" in v:
        n = _clamp("look.opacity", v["opacity"], 0.2, 1.0, out, warn)
        if n is not None:
            lk["opacity"] = n
    if "blur" in v:
        b = v["blur"]
        if _is_num(b) and float(b).is_integer():
            n = _clamp("look.blur", b, 0, 3, out, warn)
            if n is not None:
                lk["blur"] = n
        else:
            out.append("look.blur: must be 0, 1, 2 or 3")
    _unknown(v, "look.", ("opacity", "blur"), warn)
    return lk


def _floor(out, fg_name, bg_name, fg, bg, need):
    _floor_ratio(out, fg_name, bg_name, contrast(fg, bg), need)


def _floor_ratio(out, fg_name, bg_name, r, need):
    if r < need:
        shown = math.floor(r * 10) / 10
        out.append(f"contrast: {fg_name} on {bg_name} is {shown:.1f}:1, needs {need:g}:1")


def check_theme(data, pack_fonts):
    """theme.rs `check_theme` on the file's bytes. `pack_fonts` are the family names of the
    pack's own fonts. Returns {"ok", "theme", "problems", "warnings"}: `theme` is normalized
    (numbers clamped, colours lower-case, unknown keys dropped) when ok, else None."""
    def fail(*p):
        return {"ok": False, "theme": None, "problems": list(p), "warnings": []}
    if len(data) > MAX_THEME_BYTES:
        return fail(f"theme: {len(data)} bytes, at most {MAX_THEME_BYTES}")
    try:
        o = json.loads(data.decode("utf-8"), parse_constant=_no_constants)
    except ValueError as e:
        return fail(f"theme: not valid JSON ({e})")
    if not isinstance(o, dict):
        return fail("theme: must be a JSON object")
    out, warn, t = [], [], {}

    f = o.get("format")
    if "format" not in o:
        out.append("format: missing")
    elif isinstance(f, int) and not isinstance(f, bool) and f > THEME_FORMAT:
        return fail("format: needs a newer AxiDPS")
    elif isinstance(f, int) and not isinstance(f, bool) and f in (1, 2):
        t["format"] = f
    else:
        out.append("format: must be 1 or 2")
    fmt = f if isinstance(f, int) and not isinstance(f, bool) and f in (1, 2) else None
    v2 = fmt == 2
    if fmt == 1:
        for k in _THEME_KEYS[23:]:
            if k in o:
                out.append(f'format: "{k}" needs "format": 2')
    if v2 and "bars" in o:
        out.append("bars: not in format 2 (use barColour and finish)")

    def required_str(k):
        if k not in o:
            out.append(f"{k}: missing")
        elif not isinstance(o[k], str):
            out.append(f"{k}: must be a string")
        else:
            return o[k]
        return None
    tid = required_str("id")
    if tid is not None:
        if re.fullmatch(r"[a-z0-9-]{1,32}", tid, re.ASCII):
            t["id"] = tid
        else:
            out.append(f'id: "{tid}" must be 1-32 characters of a-z 0-9 -')
    if "label" not in o:
        out.append("label: missing")
    elif isinstance(o["label"], str) and 1 <= len(o["label"]) <= 32 and not (
            "<" in o["label"] or ">" in o["label"]):
        t["label"] = o["label"]
    else:
        out.append("label: must be 1-32 characters with no < or >")

    colours = _theme_colours(o.get("colours"), out, warn)

    def font_field(k, fv):
        if fv in BUNDLED_FONTS or fv in pack_fonts:
            t[k] = fv
        else:
            out.append(f'{k}: "{fv}" is not a bundled font or one of this pack\'s fonts')
    fv = required_str("font")
    if fv is not None:
        font_field("font", fv)
    if "titleFont" in o:
        if isinstance(o["titleFont"], str):
            font_field("titleFont", o["titleFont"])
        else:
            out.append("titleFont: must be a string")

    for k, lo, hi in _NUMBERS:
        if k == "barStrength" and not v2:
            continue
        if k in o:
            n = _clamp(k, o[k], lo, hi, out, warn)
            if n is not None:
                t[k] = n
    choices_list = [("titleBar", ("fill", "flat", "line")), ("rows", ("fill", "line", "row"))]
    if v2:
        choices_list += [("barColour", ("class", "one", "gradient")), ("finish", ("flat", "glass")),
                         ("meBar", ("same", "bright", "own")), ("names", ("text", "class"))]
    else:
        choices_list.append(("bars", ("plain", "glass", "blood")))
    for k, choices in choices_list:
        if k in o:
            s = _choice(k, o[k], choices, out)
            if s is not None:
                t[k] = s
    for k in ("caps", "nameEdge"):
        if k in o:
            if isinstance(o[k], bool):
                t[k] = o[k]
            else:
                out.append(f"{k}: must be true or false")
    if "meName" in o:
        m = o["meName"]
        if isinstance(m, str) and m in TOKENS:
            t["meName"] = m
        elif isinstance(m, str):
            out.append(f'meName: "{m}" is not a colour name')
        else:
            out.append("meName: must be a colour name")

    # theme.rs reads these with as_str: anything but a string counts as left out.
    bar_colour = o.get("barColour") if v2 and isinstance(o.get("barColour"), str) else None
    me_bar = o.get("meBar") if v2 and isinstance(o.get("meBar"), str) else None
    bar_one = me_bar_colour = None
    if v2:
        for k, owner, mode, want in (("barOne", "barColour", bar_colour, "one"),
                                     ("meBarColour", "meBar", me_bar, "own")):
            if k in o:
                if mode != want:
                    out.append(f'{k}: only with {owner} "{want}"')
                else:
                    h = _hex_field(k, o[k], out)
                    if h is not None:
                        t[k] = h
                        if k == "barOne":
                            bar_one = h
                        else:
                            me_bar_colour = h
            elif mode == want:
                out.append(f'{k}: missing ({owner} "{want}" needs it)')

    blood_bars = (bar_colour == "gradient") if v2 else o.get("bars") == "blood"
    blood = None
    if "blood" in o:
        if not blood_bars:
            out.append('blood: only with barColour "gradient"' if v2
                       else 'blood: only with bars "blood"')
        else:
            blood = _theme_blood(o["blood"], out, warn)
    if blood is not None:
        t["blood"] = blood
    class_colours = {}
    if v2 and "classColours" in o:
        cc = o["classColours"]
        if not isinstance(cc, dict):
            out.append("classColours: must be an object")
        else:
            for k in CLASSES:
                if k in cc:
                    h = _hex_field(f"classColours.{k}", cc[k], out)
                    if h is not None:
                        class_colours[k] = h
            _unknown(cc, "classColours.", CLASSES, warn)
            t["classColours"] = dict(class_colours)
    if "effects" in o:
        e = _theme_effects(o["effects"], fmt, out, warn)
        if e is not None:
            t["effects"] = e
    if "look" in o:
        lk = _theme_look(o["look"], out, warn)
        if lk is not None:
            t["look"] = lk
    _unknown(o, "", _THEME_KEYS, warn)

    if colours is not None:
        for fg in ("text", "dim", "title"):
            for bg in ("bg", "bar", "raise"):
                _floor(out, fg, bg, colours[fg], colours[bg], TEXT_CONTRAST)
        _floor(out, "faint", "bg", colours["faint"], colours["bg"], FAINT_CONTRAST)
        gradient = None
        if blood_bars and ("blood" not in o or blood is not None):
            b = blood if blood is not None else blood_from(colours["accent"], colours["accent-line"])
            gradient = b
            for k in ("from", "to"):
                _floor(out, "text", f"blood.{k}", colours["text"], b[k], TEXT_CONTRAST)
            for k in ("meFrom", "meTo"):
                _floor(out, "white", f"blood.{k}", "#ffffff", b[k], TEXT_CONTRAST)
        class_bars = v2 and bar_colour in (None, "class")

        def cls(i):
            return class_colours.get(CLASSES[i], DEFAULT_CLASS[i])

        # Class and one bars mix in at the theme's strength (or its finish's); gradient at full.
        strength = t.get("barStrength")
        if strength is None:
            if bar_colour not in (None, "class", "one"):
                strength = 1.0
            else:
                strength = GLASS_STRENGTH if o.get("finish") == "glass" else FLAT_STRENGTH

        def mix(c):
            return bar_mix(colours["bg"], c, strength)

        text = colours["text"]
        if bar_colour == "one" and bar_one is not None:
            _floor(out, "text", "barOne", text, mix(bar_one), TEXT_CONTRAST)
        if class_bars:
            for i, name in enumerate(CLASSES):
                _floor(out, "text", f"{name} bar", text, mix(cls(i)), TEXT_CONTRAST)
        if me_bar == "bright":
            if bar_colour == "one" and bar_one is not None:
                _floor(out, "text", "your bright bar", text, mix(bright(bar_one)), TEXT_CONTRAST)
            elif class_bars:
                for i, name in enumerate(CLASSES):
                    _floor(out, "text", f"your bright {name} bar", text, mix(bright(cls(i))),
                           TEXT_CONTRAST)
        if v2 and o.get("names") == "class":
            for i, name in enumerate(CLASSES):
                for bg in ("bg", "raise"):
                    _floor(out, name, bg, cls(i), colours[bg], TEXT_CONTRAST)
            for i, name in enumerate(CLASSES):
                fg = cls(i)
                if bar_colour == "one":
                    if bar_one is not None:
                        _floor(out, name, "barOne", fg, mix(bar_one), TEXT_CONTRAST)
                elif class_bars:
                    _floor(out, name, "its bar", fg, mix(fg), BAR_NAME_CONTRAST)
                elif gradient is not None:
                    low = min(contrast(fg, mix(gradient["from"])), contrast(fg, mix(gradient["to"])))
                    _floor_ratio(out, name, "blood", low, TEXT_CONTRAST)
        if me_bar_colour is not None:
            _floor(out, "white", "meBarColour", "#ffffff", me_bar_colour, TEXT_CONTRAST)
        t["colours"] = colours
    if out:
        return {"ok": False, "theme": None, "problems": out, "warnings": []}
    return {"ok": True, "theme": t, "problems": [], "warnings": warn}


def _file_in(entry, files):
    """The bytes of the package file `entry` names (serve.rs `resolve`), or None."""
    if not _resolves(entry, files):
        return None
    rel = _percent_decode(entry)
    return files["/".join(c for c in rel.split("/") if c not in ("", "."))]


def pack_content(manifest, files):
    """scan.rs `check_content`: (problems, warnings, themes) for a pack's fonts and themes.
    `themes` are the normalized theme objects. Fonts are checked first, so a theme can name them."""
    problems, warnings, themes = [], [], []
    if not manifest["themes"] and not manifest["fonts"]:
        return problems, warnings, themes
    families, blobs, total = [], [], 0
    for f in manifest["fonts"]:
        body = _file_in(f, files)
        if body is None:
            problems.append(f'fonts: "{f}" is not a file in the plugin')
            break
        total += len(body)
        blobs.append((f, body))
    else:
        if total > MAX_FONTS_BYTES:
            problems.append(f"fonts: {total / (1024 * 1024):.1f} MB in all, at most "
                            f"{MAX_FONTS_BYTES // (1024 * 1024)} MB")
        else:
            for f, body in blobs:
                if len(body) > MAX_FONT_BYTES:
                    problems.append(f'fonts: "{f}" is {-(-len(body) // 1024)} KB, at most '
                                    f"{MAX_FONT_BYTES // 1024} KB")
                    break
                if sniff_font(body) is None:
                    problems.append(f'fonts: "{f}" is not a font file')
                    break
    families = [font_family(f) for f in manifest["fonts"]]
    seen = {}
    for t in manifest["themes"]:
        body = _file_in(t, files)
        if body is None:
            problems.append(f'themes: "{t}" is not a file in the plugin')
            continue
        got = check_theme(body[:MAX_THEME_BYTES + 1], families)
        if got["ok"]:
            tid = got["theme"]["id"]
            if tid in seen:
                problems.append(f'themes: "{t}": id: "{tid}" is used by "{seen[tid]}"')
                continue
            seen[tid] = t
            warnings += [f'themes: "{t}": {w}' for w in got["warnings"]]
            themes.append(got["theme"])
        else:
            problems += [f'themes: "{t}": {p}' for p in got["problems"]]
    return problems, warnings, themes


MAX_CURSORS = 64


def _cursors(o, out):
    """manifest.rs `parse_cursors`: the optional `cursors` list (axidps 1.2.12+)."""
    cs = _str_list(o, "cursors", out)
    if len(cs) > MAX_CURSORS:
        out.append(f"cursors: {len(cs)} given, at most {MAX_CURSORS}")
    for i, c in enumerate(cs):
        if not _valid_entry(c):
            out.append(f'cursors: "{c}" must be a path inside the plugin folder')
        elif not c.lower().endswith((".cur", ".png")):
            out.append(f'cursors: "{c}" must be a .cur or .png file')
        elif c in cs[:i]:
            out.append(f'cursors: "{c}" is listed twice')
    return cs


def _content_list(o, key, api, limit, exts, out):
    """manifest.rs `parse_themes` / `parse_fonts`: paths inside the plugin folder with one of
    `exts`, each once, at most `limit`. Needs api 2."""
    lst = _str_list(o, key, out)
    if lst and api == 1:
        out.append(f'{key}: a theme pack needs "api": 2')
    if len(lst) > limit:
        out.append(f"{key}: {len(lst)} given, at most {limit}")
    names = " or ".join(exts)
    for i, t in enumerate(lst):
        if not _valid_entry(t):
            out.append(f'{key}: "{t}" must be a path inside the plugin folder')
        elif not t.lower().endswith(exts):
            out.append(f'{key}: "{t}" must be a {names} file')
        elif t in lst[:i]:
            out.append(f'{key}: "{t}" is listed twice')
    return lst


def _hotkeys(o, out):
    """manifest.rs `parse_hotkeys`: the optional `hotkeys` list."""
    a = o.get("hotkeys")
    if "hotkeys" not in o:
        return []
    if not isinstance(a, list):
        out.append("hotkeys: must be a list")
        return []
    if len(a) > MAX_HOTKEYS:
        out.append(f"hotkeys: {len(a)} given, at most {MAX_HOTKEYS}")
    hotkeys = []
    for i, h in enumerate(a):
        ctx = f"hotkeys[{i}]."
        if not isinstance(h, dict):
            out.append(f"hotkeys[{i}]: must be an object")
            continue
        hid = _str_field(h, "id", ctx, out)
        if hid is not None and (not _valid_window_id(hid) or len(hid) > 32):
            out.append(f'{ctx}id: "{hid}" must be 1-32 characters of a-z 0-9 -')
        name = _str_field(h, "name", ctx, out)
        if name is not None and len(name) > 60:
            out.append(f"{ctx}name: at most 60 characters")
        default = h.get("default")
        if isinstance(default, str):
            w = hotkey_parse(default)
            if w is None:
                out.append(f'{ctx}default: "{default}" is not a key axidps knows (like '
                           "Ctrl+Shift+K or F7; Alt+Shift+M, H and L are axidps's)")
                default = None
            else:
                default = hotkey_name(w)
        elif default is not None:
            out.append(f"{ctx}default: must be a string")
            default = None
        if hid is not None and name is not None:
            if any(x["id"] == hid for x in hotkeys):
                out.append(f'{ctx}id: "{hid}" is used twice')
            hotkeys.append({"id": hid, "name": name, "default": default})
    return hotkeys


# ---------------------------------------------------------------- hotkey names (hotkey.rs)

HOTKEY_CTRL = 1 << 8
HOTKEY_SHIFT = 1 << 9
HOTKEY_ALT = 1 << 10
# hotkey.rs `KEYS`: named keys and their virtual-key codes. Letters and digits are in _vk.
_KEYS = (("Insert", 0x2D), ("Delete", 0x2E), ("Home", 0x24), ("End", 0x23), ("PageUp", 0x21),
         ("PageDown", 0x22), ("Up", 0x26), ("Down", 0x28), ("Left", 0x25), ("Right", 0x27),
         ("Space", 0x20), ("Backspace", 0x08), ("Tab", 0x09), ("Enter", 0x0D), ("Pause", 0x13),
         ("-", 0xBD), ("=", 0xBB), ("[", 0xDB), ("]", 0xDD), ("\\", 0xDC), (";", 0xBA),
         ("'", 0xDE), (",", 0xBC), (".", 0xBE), ("/", 0xBF), ("`", 0xC0))


def _vk(key):
    if re.fullmatch(r"[A-Z0-9]", key, re.ASCII):
        return ord(key)
    m = re.fullmatch(r"F([1-9][0-9]*)", key, re.ASCII)
    if m and 1 <= int(m[1]) <= 24:
        return 0x70 + int(m[1]) - 1
    m = re.fullmatch(r"Num([0-9])", key, re.ASCII)
    if m:
        return 0x60 + int(m[1])
    return next((v for n, v in _KEYS if n == key), None)


def _key_name(vk):
    if 0x30 <= vk <= 0x39 or 0x41 <= vk <= 0x5A:
        return chr(vk)
    if 0x70 <= vk <= 0x87:
        return f"F{vk - 0x70 + 1}"
    if 0x60 <= vk <= 0x69:
        return f"Num{vk - 0x60}"
    return next((n for n, v in _KEYS if v == vk), None)


def hotkey_reserved(w):
    """axidps's own keys: Alt+Shift+M (the hub), H (hide) and L (move windows)."""
    return (w & (HOTKEY_CTRL | HOTKEY_SHIFT | HOTKEY_ALT) == HOTKEY_SHIFT | HOTKEY_ALT
            and w & 0xFF in (0x4D, 0x48, 0x4C))


def hotkey_parse(name):
    """hotkey.rs `parse`: modifiers (Ctrl, Shift, Alt) in any order, then one key. None for
    anything else and for axidps's own keys."""
    *mods, key = name.split("+")
    w = _vk(key)
    if w is None:
        return None
    bits = {"Ctrl": HOTKEY_CTRL, "Shift": HOTKEY_SHIFT, "Alt": HOTKEY_ALT}
    for m in mods:
        bit = bits.get(m)
        if bit is None or w & bit:
            return None
        w |= bit
    return None if hotkey_reserved(w) else w


def hotkey_name(w):
    """hotkey.rs `name`: modifiers in the order Ctrl, Shift, Alt, then the key."""
    if w & ~(0xFF | HOTKEY_CTRL | HOTKEY_SHIFT | HOTKEY_ALT) or hotkey_reserved(w):
        return None
    key = _key_name(w & 0xFF)
    if key is None:
        return None
    return "".join(m for bit, m in ((HOTKEY_CTRL, "Ctrl+"), (HOTKEY_SHIFT, "Shift+"),
                                    (HOTKEY_ALT, "Alt+")) if w & bit) + key


def _window(w, i, out):
    ctx = f"windows[{i}]."
    if not isinstance(w, dict):
        out.append(f"windows[{i}]: must be an object")
        return None
    before = len(out)
    wid = _str_field(w, "id", ctx, out)
    if wid is not None and not _valid_window_id(wid):
        out.append(f'{ctx}id: "{wid}" must be a-z 0-9 -')
    title = _str_field(w, "title", ctx, out)
    entry = _str_field(w, "entry", ctx, out)
    if entry is not None and not _valid_entry(entry):
        out.append(f'{ctx}entry: "{entry}" must be a path inside the plugin folder')
    desc = w.get("description", "")
    if not isinstance(desc, str):
        out.append(f"{ctx}description: must be a string")
    icon = w.get("icon")
    icon = icon if icon in ICONS else "plug"
    if "open" in w and not isinstance(w["open"], bool):
        out.append(f"{ctx}open: must be true or false")
    if "place" in w and w["place"] not in ("beside-meter", "below-meter"):
        out.append(f'{ctx}place: must be "beside-meter" or "below-meter"')
    if "popup" in w and not isinstance(w["popup"], bool):
        out.append(f"{ctx}popup: must be true or false")
    elif w.get("popup") is True and w.get("in") == "hub":
        out.append(f"{ctx}popup: a hub page can't be a pop-up")
    if len(out) != before:
        return None
    return {"id": wid, "title": title, "entry": entry, "icon": icon, "popup": w.get("popup") is True}


# ---------------------------------------------------------------- registry entries

ENTRY_FIELDS = ("id", "owner", "maintainers", "repo", "description", "icon", "verify",
                "elevated", "versions", "auto", "thumbnail", "screenshots", "hidden")
# `hidden: true` lists the whole plugin for the store's testers only; `preview: true` on a
# version offers that version to testers only (testers.json).
VERSION_FIELDS = {"version", "tag", "asset"}

# Store page media: a thumbnail, screenshots and README.md, fetched from the plugin's repo at the
# newest version's tag (raw.githubusercontent.com only; the host checks the same).
IMAGE_TYPES = ("png", "jpg", "jpeg", "webp", "gif")
MAX_IMAGE = 2 * 1024 * 1024
MAX_README = 256 * 1024
MAX_SCREENSHOTS = 6
MAX_README_IMAGES = 12
RAW_PREFIX = "https://raw.githubusercontent.com/"
_PATH_PART = re.compile(r"[A-Za-z0-9._+-]{1,100}", re.ASCII)
# A part that may also have spaces inside it (not at either end), like "Ring White.cur".
_SPACED_PART = re.compile(r"[A-Za-z0-9._+-](?:[A-Za-z0-9._+ -]{0,98}[A-Za-z0-9._+-])?", re.ASCII)


def _clean_path(path, spaces=False):
    """`path` as a repo-relative path with `.` parts dropped, or None if it has `..`, an empty
    part, a leading `/` or characters outside A-Z a-z 0-9 . _ + -. With `spaces`, a part may
    also have spaces inside it (cursor files are often named like "Ring White.cur")."""
    if not isinstance(path, str) or path.startswith("/") or len(path) > 400:
        return None
    part = _SPACED_PART if spaces else _PATH_PART
    parts = [p for p in path.split("/") if p != "."]
    if not parts or any(p in ("", "..") or not part.fullmatch(p) for p in parts):
        return None
    return "/".join(parts)


def media_path(ref, repo, spaces=False):
    """The repo-relative path that `ref` names in `repo` ("owner/name"), or None. `ref` is a
    path (resolved against the repo root) or an https link into the same repo:
    raw.githubusercontent.com/<repo>/<ref>/<path> or github.com/<repo>/blob|raw/<ref>/<path>.
    A link's own ref is ignored: media is always fetched at the newest version's tag.
    `spaces` lets a plain path have spaces inside its parts (see _clean_path)."""
    if not isinstance(ref, str) or not isinstance(repo, str):
        return None
    ref = ref.strip()
    if "://" not in ref:
        return _clean_path(ref, spaces)
    ref = ref.split("#", 1)[0].split("?", 1)[0]
    owner_name = repo.lower() + "/"
    for prefix, kinds in ((RAW_PREFIX, None), ("https://github.com/", ("blob", "raw"))):
        if not ref.startswith(prefix):
            continue
        rest = ref[len(prefix):]
        if not rest.lower().startswith(owner_name):
            return None
        parts = rest[len(owner_name):].split("/")
        if kinds is not None:
            if not parts or parts[0] not in kinds:
                return None
            parts = parts[1:]
        if len(parts) < 2 or not parts[0]:
            return None
        return _clean_path("/".join(parts[1:]))
    return None


def image_path(ref, repo):
    """media_path() of an image of a supported type (png, jpg, jpeg, webp, gif), else None."""
    path = media_path(ref, repo)
    if path is None or "." not in path.rsplit("/", 1)[-1]:
        return None
    return path if path.rsplit(".", 1)[1].lower() in IMAGE_TYPES else None


def media_url(repo, tag, path):
    """The raw URL of `path` at `tag`. Spaces (only cursor paths have them) become %20."""
    return f"{RAW_PREFIX}{repo}/{tag}/{path.replace(' ', '%20')}"


_IMAGE_REF = ("must be a path in the plugin's repo or an https link into it "
              "(raw.githubusercontent.com or github.com/.../blob|raw/...), to a "
              f"{', '.join(IMAGE_TYPES)} file, with no .. or other hosts")


def check_entry(entry, file_id):
    """Problems with a `plugins/<file_id>.json` entry."""
    if not isinstance(entry, dict):
        return ["the entry must be a JSON object"]
    out = [f"{k}: not a known field" for k in entry if k not in ENTRY_FIELDS]
    eid = entry.get("id")
    if not valid_id(eid):
        out.append("id: must be 3-48 characters of a-z 0-9 . -")
    elif eid.startswith("axidps."):
        out.append("id: axidps.* ids are reserved for bundled plugins")
    if eid != file_id:
        out.append(f"id: must match the file name (plugins/{file_id}.json)")
    if not valid_login(entry.get("owner")):
        out.append("owner: must be a GitHub login")
    m = entry.get("maintainers", [])
    if not isinstance(m, list) or not all(valid_login(x) for x in m):
        out.append("maintainers: must be a list of GitHub logins")
    repo = entry.get("repo")
    if (not isinstance(repo, str) or not _REPO.fullmatch(repo)
            or repo.split("/")[1] in (".", "..")):
        out.append('repo: must be "owner/name" of a GitHub repository')
    d = entry.get("description", "")
    if not isinstance(d, str) or len(d) > 300 or any(unicodedata.category(c) == "Cc" for c in d):
        out.append("description: must be text of at most 300 characters")
    if "icon" in entry and entry["icon"] not in ICONS:
        out.append(f"icon: \"{entry['icon']}\" isn't an icon axidps has; pick one from "
                   "https://github.com/darkharasho/axidps/blob/main/docs/plugins/icons.md")
    if "thumbnail" in entry and image_path(entry["thumbnail"], repo) is None:
        out.append(f"thumbnail: {_IMAGE_REF}")
    if "screenshots" in entry:
        shots = entry["screenshots"]
        if not isinstance(shots, list):
            out.append("screenshots: must be a list")
        else:
            if len(shots) > MAX_SCREENSHOTS:
                out.append(f"screenshots: {len(shots)} given, at most {MAX_SCREENSHOTS}")
            for i, x in enumerate(shots):
                if image_path(x, repo) is None:
                    out.append(f"screenshots[{i}]: {_IMAGE_REF}")
    if not isinstance(entry.get("verify", False), bool):
        out.append("verify: must be true or false")
    if not isinstance(entry.get("auto", True), bool):
        out.append("auto: must be true or false")
    if not isinstance(entry.get("hidden", False), bool):
        out.append("hidden: must be true or false")
    el = entry.get("elevated")
    if not isinstance(el, list):
        out.append("elevated: list the deeper permissions the plugin needs ([] for none)")
    else:
        for i, x in enumerate(el):
            if x in PRIVILEGED:
                out.append(f'elevated: "{x}" is only for plugins built into axidps')
            elif x not in DEEPER:
                out.append(f'elevated: "{x}" is not a deeper permission ({", ".join(DEEPER)})')
            elif x in RESERVED:
                out.append(f'elevated: "{x}" has no API in axidps yet, so it can\'t be granted')
            elif x in el[:i]:
                out.append(f'elevated: "{x}" is listed twice')
    vs = entry.get("versions")
    if not isinstance(vs, list) or not vs:
        out.append("versions: must be a non-empty list")
        return out
    seen = set()
    for i, v in enumerate(vs):
        ctx = f"versions[{i}]"
        if not isinstance(v, dict) or set(v) - {"preview"} != VERSION_FIELDS:
            out.append(f"{ctx}: must be {{version, tag, asset}}, and optionally preview")
            continue
        if not isinstance(v.get("preview", False), bool):
            out.append(f"{ctx}.preview: must be true or false")
        if not valid_semver(v["version"]):
            out.append(f"{ctx}.version: not a semantic version (like 1.0.0)")
        elif v["version"] in seen:
            out.append(f"{ctx}.version: listed twice")
        seen.add(v["version"] if isinstance(v["version"], str) else None)
        if not isinstance(v["tag"], str) or not _NAME.fullmatch(v["tag"]):
            out.append(f"{ctx}.tag: must be 1-100 characters of A-Z a-z 0-9 . _ + -")
        a = v["asset"]
        if not isinstance(a, str) or not _NAME.fullmatch(a) or not a.endswith(".zip"):
            out.append(f"{ctx}.asset: must be a .zip file name of A-Z a-z 0-9 . _ + -")
    return out


def testers_problems(obj):
    """Problems with testers.json: {"testers": [{"login", "key"}]}, the key a 32-byte Ed25519
    public key in base64 (the tester's `axidps plugin dev-key`), no login or key twice."""
    if not isinstance(obj, dict) or set(obj) != {"testers"} or not isinstance(obj["testers"], list):
        return ['must be {"testers": [{"login", "key"}, ...]}']
    out, logins, keys = [], set(), set()
    for i, t in enumerate(obj["testers"]):
        ctx = f"testers[{i}]"
        if not isinstance(t, dict) or set(t) != {"login", "key"}:
            out.append(f"{ctx}: must be {{login, key}}")
            continue
        if not valid_login(t["login"]):
            out.append(f"{ctx}.login: must be a GitHub login")
        elif t["login"].lower() in logins:
            out.append(f"{ctx}.login: {t['login']} is listed twice")
        else:
            logins.add(t["login"].lower())
        if _b64(t["key"], 32) is None:
            out.append(f"{ctx}.key: must be a 32-byte key in base64 (axidps plugin dev-key)")
        elif t["key"] in keys:
            out.append(f"{ctx}.key: listed twice")
        else:
            keys.add(t["key"])
    return out


def mirror_tag(pid, version):
    """The registry release a version's zip is mirrored to."""
    return f"{pid}@{version}"


def asset_name(pid, version):
    return f"{pid}-{version}.zip"


def package_url(pid, version):
    return f"{PACKAGE_PREFIX}{mirror_tag(pid, version)}/{asset_name(pid, version)}"


# ---------------------------------------------------------------- packages

UNICODE_PATH_EXTRA = 0x7075


def _extra_ids(extra):
    """The header ids of a zip entry's extra fields."""
    ids, i = [], 0
    while i + 4 <= len(extra):
        hid, size = int.from_bytes(extra[i:i + 2], "little"), int.from_bytes(extra[i + 2:i + 4], "little")
        ids.append(hid)
        i += 4 + size
    return ids


def log_safe(s):
    """`s` for a log line: printable characters only, no line breaks, and no leading `::` that
    GitHub Actions would read as a workflow command."""
    s = "".join(c if c.isprintable() else " " for c in str(s))
    return " " + s if s.lstrip().startswith("::") else s


def _components(info):
    """install.rs `components` on the entry's raw name: (parts, is_dir) or raises ValueError."""
    # The zip crate the client uses replaces the header name with an Info-ZIP Unicode Path
    # extra field when its CRC matches, so the name checked here could differ from the one
    # installed: refuse such entries, and any name zipfile itself rewrote.
    if UNICODE_PATH_EXTRA in _extra_ids(info.extra):
        raise ValueError(f'entry "{log_safe(info.filename)}": a Unicode Path extra field '
                         "(names must be in the header only)")
    if info.orig_filename != info.filename and "\0" not in info.orig_filename:
        raise ValueError(f'entry "{log_safe(info.orig_filename)}": its name reads differently '
                         "in different zip readers")
    raw = (info.orig_filename.encode("utf-8") if info.flag_bits & 0x800
           else info.orig_filename.encode("cp437"))
    try:
        name = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("an entry name isn't UTF-8") from None
    shown = "".join(c if c.isprintable() else "?" for c in name)

    def bad(why):
        return ValueError(f'entry "{shown}": {why}')
    if any(unicodedata.category(c) == "Cc" for c in name):
        raise bad("control characters in the name")
    if "\\" in name:
        raise bad("\\ in the name")
    if ":" in name:
        raise bad("a drive letter or : in the name")
    if name.startswith("/"):
        raise bad("an absolute path")
    is_dir = name.endswith("/")
    parts = (name[:-1] if is_dir else name).split("/")
    for p in parts:
        if p == "":
            raise bad("an empty path component")
        if p in (".", ".."):
            raise bad("a . or .. component")
    return parts, is_dir


def _unpack(data):
    """install.rs `unpack`, in memory: {path: bytes} of the plain files, or raises ValueError."""
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        infos = z.infolist()
    except (zipfile.BadZipFile, ValueError, OSError, EOFError) as e:
        raise ValueError(f"not a zip: {e}") from None
    if len(infos) > MAX_FILES * 2:
        raise ValueError(f"more than {MAX_FILES} files")
    seen = {}

    def claim(path, is_dir):
        key = path.lower()
        if key in seen:
            p, d = seen[key]
            if is_dir and d and p == path:
                return
            raise ValueError(f'entry "{path}": a duplicate path')
        seen[key] = (path, is_dir)
    files, total = {}, 0
    for info in infos:
        parts, is_dir = _components(info)
        path = "/".join(parts)
        mode = info.external_attr >> 16 if info.create_system == 3 else 0
        kind = mode & 0o170000
        if kind not in (0, 0o040000 if is_dir else 0o100000):
            raise ValueError(f'entry "{path}": not a plain file')
        for n in range(1, len(parts)):
            claim("/".join(parts[:n]), True)
        claim(path, is_dir)
        if is_dir:
            continue
        if len(files) + 1 > MAX_FILES:
            raise ValueError(f"more than {MAX_FILES} files")
        left = MAX_UNPACKED - total
        try:
            with z.open(info) as f:
                body = f.read(left + 1)
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, ValueError, OSError,
                EOFError) as e:
            raise ValueError(f'entry "{path}": {e}') from None
        total += len(body)
        if total > MAX_UNPACKED:
            raise ValueError(f"unpacks to more than {MAX_UNPACKED} bytes")
        files[path] = body
    return files


def check_package(zip_path, entry, version):
    """A downloaded package checked as an install would check it: (manifest, tree, sha256,
    problems). `manifest` is None and `tree` is None when the package can't be used."""
    with open(zip_path, "rb") as f:
        data = f.read(ZIP_CAP + 1)
    sha = sha256_hex(data)
    if len(data) > ZIP_CAP:
        return None, None, sha, [f"the zip is more than {ZIP_CAP} bytes"]
    try:
        files = _unpack(data)
    except ValueError as e:
        return None, None, sha, [str(e)]
    tree = tree_hash(list(files.items()))
    if MANIFEST_FILE not in files:
        return None, tree, sha, [f"the package has no {MANIFEST_FILE} at its root"]
    manifest, problems = manifest_problems(files[MANIFEST_FILE], files)
    if manifest is not None:
        content, _, themes = pack_content(manifest, files)
        problems += content
        # What this version brings, for the store to show before install (index.rs `Contents`).
        manifest["contents"] = {"windows": len(manifest["windows"]),
                                "cursors": len(manifest["cursors"]),
                                "fonts": len(manifest["fonts"]), "themes": themes}
    eid = entry.get("id") if isinstance(entry, dict) else None
    if not valid_id(eid) or eid.startswith("axidps."):
        problems.append(f'"{eid}" is not a store plugin id')
    if manifest is not None and (manifest["id"] != eid or manifest["version"] != version):
        problems.append(f"the package is {manifest['id']} {manifest['version']}, "
                        f"the entry says {eid} {version}")
    return (manifest if not problems else None), tree, sha, problems
