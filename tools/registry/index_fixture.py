"""Writes the `index-from-python` fixture that axidps's crates/axidps-plugins tests parse
(tests/fixtures/index-from-python/): an index built by build_index.build from one entry, a
mirrored zip, an approval, a pass and a revoked.json, signed with throwaway keys made by
openssl at generation time (only their public halves are written). The listing has a
thumbnail, screenshots and a README with images, served by a fake fetch from the files it writes under
<out>/repo/: <out>/repo/<path> is raw.githubusercontent.com/someone/hello/v1.0.0/<path>.

Run: python3 -I tools/registry/index_fixture.py --out <dir>
Then copy <dir> over axidps's tests/fixtures/index-from-python/."""

import argparse
import base64
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import build_index  # noqa: E402
import lib  # noqa: E402

GENERATED = "2026-11-26T12:00:00Z"
PID, VERSION, TAG, REPO = "example.hello", "1.0.0", "v1.0.0", "someone/hello"

MANIFEST = {
    "id": PID, "name": "Hello", "version": VERSION, "api": 1,
    "permissions": ["fight", "world"], "network": ["api.example.com"],
    "windows": [{"id": "hello", "title": "Hello", "entry": "index.html", "icon": "chart"}],
}
ENTRY = {
    "id": PID, "owner": "someone", "repo": REPO, "description": "Says hi.", "icon": "chart",
    "elevated": ["world"],
    "versions": [{"version": VERSION, "tag": TAG, "asset": "hello.zip"}],
    "thumbnail": "media/thumb.png",
    "screenshots": ["media/shot1.png", f"https://github.com/{REPO}/blob/main/media/shot2.gif"],
}
README = """# Hello

Says hi.

![First screenshot](media/shot1.png)

![Logo](<./media/logo.png> "The logo")

![Elsewhere](https://example.com/elsewhere.png)
"""


def _png(w, h, rgb):
    """A plain RGB PNG of one colour."""
    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data)))
    rows = b"".join(b"\0" + bytes(rgb) * w for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))


# A 1x1 GIF.
GIF = base64.b64decode("R0lGODlhAQABAIAAAP///wAAACH5BAEAAAAALAAAAAABAAEAAAICRAEAOw==")

MEDIA = {
    "media/thumb.png": _png(16, 9, (0x2a, 0x6f, 0xdb)),
    "media/shot1.png": _png(16, 9, (0xdb, 0x6f, 0x2a)),
    "media/shot2.gif": GIF,
    "media/logo.png": _png(4, 4, (0x30, 0xc0, 0x60)),
    "README.md": README.encode(),
}


def _key():
    return subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519"], capture_output=True,
                          check=True).stdout


def _pub(key_pem):
    return base64.b64encode(lib.raw_public(lib.public_pem(key_pem))).decode()


def _write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())


def _zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in (("axidps-plugin.json", json.dumps(MANIFEST, indent=2).encode()),
                           ("index.html", b"<p>Hello</p>\n")):
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            z.writestr(info, data)
    return buf.getvalue()


def fetch(url, limit):
    prefix = lib.media_url(REPO, TAG, "")
    data = MEDIA.get(url[len(prefix):]) if url.startswith(prefix) else None
    return None if data is None else data[:limit + 1]


def make(out, index_key=None, approver_key=None):
    """Writes the fixture into `out`; returns (index, warnings)."""
    index_key, approver_key = index_key or _key(), approver_key or _key()
    zip_bytes = _zip()
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as packages:
        _write(os.path.join(root, "keys", "approvers.txt"), _pub(approver_key) + "\n")
        _write(os.path.join(root, "plugins", f"{PID}.json"), json.dumps(ENTRY, indent=2))
        _write(os.path.join(packages, lib.mirror_tag(PID, VERSION) + ".zip"), zip_bytes)
        manifest, tree, _, problems = lib.check_package(
            os.path.join(packages, lib.mirror_tag(PID, VERSION) + ".zip"), ENTRY, VERSION)
        assert not problems, problems
        signed = {
            f"approvals/{PID}/{VERSION}.json": ("approval", {
                "id": PID, "version": VERSION, "tree": tree, "verified": True,
                "grant": ["world"], "signed": "2026-11-26"}),
            "passes/someone.json": ("pass", {
                "login": "someone", "ids": ["example.*"], "grant": ["world"],
                "expires": "2027-02-24", "key": _pub(_key())}),
            "revoked.json": ("revoked", {
                "seq": 1, "versions": [], "ids": [], "passes": [], "standing": [],
                "verifications": [{"id": "example.other", "version": "0.1.0",
                                   "reason": "test"}]}),
        }
        for rel, (kind, body) in signed.items():
            _write(os.path.join(root, rel), json.dumps(lib.sign(kind, body, approver_key)))
        _write(os.path.join(root, "popularity-baseline.json"),
               json.dumps({"counts": {lib.mirror_tag(PID, VERSION): 10}}))
        index, warnings = build_index.build(
            root, packages, GENERATED, fetch=fetch,
            counts={lib.mirror_tag(PID, VERSION): 52},
            listed={PID: "2026-11-20T09:30:00Z"})
    data = build_index.render(index)
    _write(os.path.join(out, "index.json"), data)
    _write(os.path.join(out, "index.json.sig"), lib.sign_bytes(lib.INDEX_PREFIX, data, index_key) + "\n")
    _write(os.path.join(out, "index.pub"), _pub(index_key) + "\n")
    _write(os.path.join(out, "approver.pub"), _pub(approver_key) + "\n")
    _write(os.path.join(out, f"{PID}-{VERSION}.zip"), zip_bytes)
    for path, body in MEDIA.items():
        _write(os.path.join(out, "repo", path), body)
    return index, warnings


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    index, warnings = make(a.out)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    print(f"wrote {a.out}: {len(index['plugins'])} plugin(s), {len(warnings)} warning(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
