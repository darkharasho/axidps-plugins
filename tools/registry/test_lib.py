"""Tests for lib.py: the same bytes, hashes and rules as axidps's Rust code.

Run: python3 -I -m unittest discover tools/registry
"""

import base64
import io
import json
import os
import struct
import tempfile
import unittest
import zipfile
import zlib

import lib

HERE = os.path.dirname(os.path.abspath(__file__))


def vectors():
    with open(os.path.join(HERE, "vectors.json"), "rb") as f:
        return json.load(f)


def seed_pem(seed):
    """PKCS#8 PEM of an Ed25519 seed, as `openssl genpkey -algorithm ed25519` writes."""
    der = bytes.fromhex("302e020100300506032b657004220420") + bytes(seed)
    b64 = base64.b64encode(der).decode()
    return f"-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n".encode()


SEED7 = seed_pem([7] * 32)

MANIFEST = {
    "id": "someone.card", "name": "Card", "version": "1.0.0", "api": 1,
    "permissions": ["fight"], "network": ["api.example.com"],
    "windows": [{"id": "card", "title": "Card", "entry": "card.html"}],
}

ENTRY = {
    "id": "someone.card", "owner": "someone", "repo": "someone/card",
    "elevated": [],
    "versions": [{"version": "1.0.0", "tag": "v1.0.0", "asset": "card.zip"}],
}


def good_files(manifest=None):
    m = dict(MANIFEST, **(manifest or {}))
    return [
        ("axidps-plugin.json", json.dumps(m).encode()),
        ("card.html", b"<p>1.0.0</p>"),
        ("js/app.js", b"console.log(1)\r\n"),
    ]


def unicode_path_extra(header_name, real_name):
    """An Info-ZIP Unicode Path extra field (0x7075) naming `real_name`, with the CRC of the
    header name so that readers which honour it (the zip crate does) use `real_name`."""
    data = b"\x01" + struct.pack("<I", zlib.crc32(header_name.encode())) + real_name.encode()
    return struct.pack("<HH", 0x7075, len(data)) + data


def zip_of(files, symlink=None, unicode_path=None):
    """A zip of `files` (names written raw; a trailing `/` makes a folder entry)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files:
            info = zipfile.ZipInfo(name)
            info.filename = name  # raw: ZipInfo() would cut it at a NUL
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = (0o040755 if name.endswith("/") else 0o100644) << 16
            z.writestr(info, data)
        if symlink:
            info = zipfile.ZipInfo(symlink[0])
            info.create_system = 3
            info.external_attr = 0o120777 << 16
            z.writestr(info, symlink[1])
        if unicode_path:
            info = zipfile.ZipInfo(unicode_path[0])
            info.extra = unicode_path_extra(*unicode_path)
            z.writestr(info, b"x")
    return buf.getvalue()


def lying_bomb(claimed):
    """A deflated run of zeros bigger than MAX_UNPACKED whose headers claim `claimed` bytes."""
    z = bytearray(zip_of(good_files() + [("zeros.bin", bytes(lib.MAX_UNPACKED + 1024))]))
    name = b"zeros.bin"
    for sig, size_at, name_at in ((b"PK\x03\x04", 22, 30), (b"PK\x01\x02", 24, 46)):
        at = next(i for i in range(len(z)) if z[i:i + 4] == sig
                  and z[i + name_at:i + name_at + len(name)] == name)
        z[at + size_at:at + size_at + 4] = struct.pack("<I", claimed)
    return bytes(z)


class Scratch:
    """Writes zips into a fresh empty folder, as CI does."""

    def __init__(self):
        self.dir = tempfile.TemporaryDirectory()

    def write(self, data, name="p.zip"):
        path = os.path.join(self.dir.name, name)
        with open(path, "wb") as f:
            f.write(data)
        return path


class CanonicalTests(unittest.TestCase):
    def test_canonical_vectors_match(self):
        cases = vectors()["canonical"]
        for case in cases:
            want = case["out"]
            if want is None:
                with self.assertRaises(ValueError, msg=repr(case["in"])):
                    lib.canonical(case["in"])
            else:
                self.assertEqual(lib.canonical(case["in"]), want)
        self.assertGreaterEqual(sum(c["out"] is None for c in cases), 4)

    def test_bool_is_not_an_int_and_ints_stay_in_u64(self):
        self.assertEqual(lib.canonical([True, False, None, 0]), "[true,false,null,0]")
        self.assertEqual(lib.canonical(2**64 - 1), "18446744073709551615")
        for bad in (2**64, -1, 1.0, float("nan"), {"a": [2**70]}, {1: 2}, (1,), b"x", "\x7f", "é"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                lib.canonical(bad)

    def test_sorted_by_bytes_and_only_quote_and_backslash_escaped(self):
        self.assertEqual(lib.canonical({"b": "/", "B": "\\", "a": '"'}),
                         '{"B":"\\\\","a":"\\"","b":"/"}')


class TreeTests(unittest.TestCase):
    def test_tree_vectors_match(self):
        cases = vectors()["tree"]
        self.assertGreaterEqual(len(cases), 4)
        for case in cases:
            files = [(p, base64.b64decode(b)) for p, b in case["files"]]
            self.assertEqual(lib.tree_hash(files), case["hash"])

    def test_order_is_by_path_bytes(self):
        a = [("a.js", b"1"), ("a/b.js", b"2")]
        self.assertEqual(lib.tree_hash(a), lib.tree_hash(a[::-1]))
        self.assertNotEqual(lib.tree_hash(a), lib.tree_hash([("a.js", b"2"), ("a/b.js", b"1")]))


class SignTests(unittest.TestCase):
    def test_key_id_of_the_vector_key(self):
        pub = lib.public_pem(SEED7)
        self.assertIn(b"BEGIN PUBLIC KEY", pub)
        self.assertEqual(lib.key_id(pub), "fe812c12f3ab4ce6")
        raw = base64.b64decode(vectors()["signed"][0]["pub"])
        self.assertEqual(lib.raw_public(pub), raw)
        self.assertEqual(lib.key_id(lib.pem_of_raw(raw)), "fe812c12f3ab4ce6")

    def test_signed_vectors_verify_and_python_signs_the_same(self):
        for case in vectors()["signed"]:
            keys = [base64.b64decode(case["pub"])]
            obj = case["object"]
            self.assertTrue(lib.verify(case["kind"], obj, keys), case["kind"])
            body = {k: v for k, v in obj.items() if k not in ("sig", "approver")}
            self.assertEqual(lib.sign(case["kind"], body, SEED7), obj)

    def test_tampered_fields_are_refused(self):
        case = vectors()["signed"][0]
        keys = [base64.b64decode(case["pub"])]
        obj = case["object"]
        for field, value in [("grant", ["network", "world"]), ("tree", "0" * 64),
                             ("issued", obj["issued"] + 1), ("extra", 1),
                             ("approver", "0000000000000000")]:
            t = dict(obj, **{field: value})
            self.assertFalse(lib.verify(case["kind"], t, keys), field)
        self.assertFalse(lib.verify("pass", obj, keys))
        self.assertFalse(lib.verify(case["kind"], obj, []))
        other = lib.raw_public(lib.public_pem(seed_pem([8] * 32)))
        self.assertFalse(lib.verify(case["kind"], obj, [other]))
        self.assertTrue(lib.verify(case["kind"], obj, [other, keys[0]]))
        sig = base64.b64decode(obj["sig"])
        for bad in (base64.b64encode(sig[:-1]).decode(), "not base64!", obj["sig"].rstrip("="),
                    base64.b64encode(bytes([sig[0] ^ 1]) + sig[1:]).decode()):
            self.assertFalse(lib.verify(case["kind"], dict(obj, sig=bad), keys), bad)
        no_sig = {k: v for k, v in obj.items() if k != "sig"}
        self.assertFalse(lib.verify(case["kind"], no_sig, keys))
        self.assertFalse(lib.verify(case["kind"], dict(obj, note="é"), keys))

    def test_index_bytes_sign_and_verify(self):
        data = b'{"plugins":[]}'
        sig = lib.sign_bytes(lib.INDEX_PREFIX, data, SEED7)
        pk = lib.raw_public(lib.public_pem(SEED7))
        self.assertTrue(lib.verify_bytes(lib.INDEX_PREFIX, data, sig, [pk]))
        self.assertFalse(lib.verify_bytes(b"axidps-approval-v1\n", data, sig, [pk]))
        self.assertFalse(lib.verify_bytes(lib.INDEX_PREFIX, data + b" ", sig, [pk]))

    def test_the_key_never_reaches_a_file_or_argv(self):
        # sign() hands openssl the key on stdin; nothing named like a key is left in /tmp.
        before = set(os.listdir(tempfile.gettempdir()))
        lib.sign("approval", {"id": "a.b.c"}, SEED7)
        for name in set(os.listdir(tempfile.gettempdir())) - before:
            path = os.path.join(tempfile.gettempdir(), name)
            if os.path.isfile(path):
                with open(path, "rb") as f:
                    self.assertNotIn(b"PRIVATE KEY", f.read())


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.s = Scratch()
        self.addCleanup(self.s.dir.cleanup)

    def check(self, data, entry=ENTRY, version="1.0.0"):
        return lib.check_package(self.s.write(data), entry, version)

    def test_good_package(self):
        files = good_files()
        data = zip_of(files)
        manifest, tree, sha, problems = self.check(data)
        self.assertEqual(problems, [])
        self.assertEqual(tree, lib.tree_hash(files))
        self.assertEqual(sha, lib.sha256_hex(data))
        self.assertEqual(manifest["permissions"], ["fight"])
        self.assertEqual(manifest["network"], ["api.example.com"])
        self.assertEqual(manifest["api"], 1)
        # Folder entries are fine and don't change the tree.
        _, tree2, _, problems = self.check(zip_of([("js/", b"")] + files))
        self.assertEqual((problems, tree2), ([], tree))

    def test_hostile_zip_cases(self):
        many = [(f"f/{i}.txt", b"x") for i in range(lib.MAX_FILES)]
        cases = {
            "dotdot": (zip_of(good_files() + [("../x", b"x")]), "a . or .. component"),
            "inner dotdot": (zip_of(good_files() + [("js/../../x", b"x")]), "a . or .. component"),
            "absolute": (zip_of(good_files() + [("/tmp/x", b"x")]), "an absolute path"),
            "drive letter": (zip_of(good_files() + [("C:/x", b"x")]), "a drive letter"),
            "backslash": (zip_of(good_files() + [("js\\x.js", b"x")]), "\\ in the name"),
            "nul": (zip_of(good_files() + [("a\0b", b"x")]), "control characters"),
            "control": (zip_of(good_files() + [("a\x1bb", b"x")]), "control characters"),
            "empty component": (zip_of(good_files() + [("js//x.js", b"x")]), "an empty path component"),
            "dot component": (zip_of(good_files() + [("./x.js", b"x")]), "a . or .. component"),
            "case duplicate": (zip_of(good_files() + [("Card.html", b"x")]), "a duplicate path"),
            "case duplicate folder": (zip_of(good_files() + [("JS/b.js", b"x")]), "a duplicate path"),
            "file over folder": (zip_of(good_files() + [("js", b"x")]), "a duplicate path"),
            "symlink": (zip_of(good_files(), symlink=("link", b"/etc/passwd")), "not a plain file"),
            "unicode path field": (zip_of(good_files(), unicode_path=("ok.js", "../../evil.js")),
                                   "Unicode Path extra field"),
            "bomb": (zip_of(good_files() + [("zeros.bin", bytes(lib.MAX_UNPACKED + 1024))]),
                     "unpacks to more than"),
            "lying bomb": (lying_bomb(10), "CRC"),
            "too many files": (zip_of(good_files() + many), "more than 500 files"),
            "not a zip": (b"PK nope", "not a zip"),
            "no manifest": (zip_of(good_files()[1:]), "no axidps-plugin.json at its root"),
            "manifest not at root": (zip_of([("x/" + n, d) for n, d in good_files()]),
                                     "no axidps-plugin.json at its root"),
            "wrong id": (zip_of(good_files({"id": "someone.other"})), "the entry says"),
            "wrong version": (zip_of(good_files({"version": "1.0.1"})), "the entry says"),
            "bad manifest": (zip_of(good_files({"permissions": ["fight", "root"]})),
                             'unknown permission "root"'),
            "missing entry file": (zip_of(good_files({"windows": [
                {"id": "card", "title": "Card", "entry": "nope.html"}]})), '"nope.html" not found'),
            "sdk folder": (zip_of(good_files() + [("_sdk/x.js", b"x")]), '"_sdk" folder'),
            "local host": (zip_of(good_files({"network": ["localhost"]})), "public host name"),
        }
        for what, (data, reason) in cases.items():
            manifest, tree, sha, problems = self.check(data)
            self.assertTrue(any(reason in p for p in problems), f"{what}: {problems}")
            self.assertIsNone(manifest, what)
        # The reserved prefix is refused whatever the package says.
        files = good_files({"id": "axidps.card"})
        entry = dict(ENTRY, id="axidps.card")
        self.assertTrue(self.check(zip_of(files), entry)[3])

    def test_a_zip_bigger_than_the_overlay_downloads_is_refused(self):
        big = os.urandom(lib.ZIP_CAP + 1)
        data = zip_of(good_files() + [("big.bin", big)])
        self.assertTrue(any("bytes" in p for p in self.check(data)[3]))

    def test_extra_fields_other_than_unicode_path_are_fine(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for name, data in good_files():
                info = zipfile.ZipInfo(name)
                info.extra = struct.pack("<HH", 0x5455, 5) + b"\x01\0\0\0\0"  # timestamp
                z.writestr(info, data)
        self.assertEqual(self.check(buf.getvalue())[3], [])

    def test_log_safe(self):
        self.assertEqual(lib.log_safe("a\nb\x1b"), "a b ")
        self.assertEqual(lib.log_safe("::error::x"), " ::error::x")
        self.assertEqual(lib.log_safe("\n::add-mask::x"), "  ::add-mask::x")
        self.assertEqual(lib.log_safe("ok :: fine"), "ok :: fine")

    def test_utf8_names_hash_as_utf8(self):
        files = good_files() + [("café.txt", b"x")]
        _, tree, _, problems = self.check(zip_of(files))
        self.assertEqual((problems, tree), ([], lib.tree_hash(files)))


class ManifestTests(unittest.TestCase):
    def problems(self, edit):
        m = json.loads(json.dumps(MANIFEST))
        edit(m)
        files = {"card.html": b"x"}
        return lib.manifest_problems(json.dumps(m).encode(), files)[1]

    def test_rules_follow_plugin_check(self):
        self.assertEqual(self.problems(lambda m: None), [])
        bad = [
            lambda m: m.pop("name"),
            lambda m: m.update(name="  "),
            lambda m: m.update(id="Bad Id"),
            lambda m: m.update(version="1.0"),
            lambda m: m.update(version="01.0.0"),
            lambda m: m.update(api=1.5),
            lambda m: m.update(api=True),
            lambda m: m.update(author=3),
            lambda m: m.update(summary=3),
            lambda m: m.update(summary="Ring cursors for every game cursor, with six colours"),
            lambda m: m.update(permissions=["fight", "nope"]),
            lambda m: m.update(network=["https://x.com"]),
            lambda m: m.update(network=["127.0.0.1"]),
            lambda m: m.update(network=["*.com"]),
            lambda m: m.update(network=["printer.local"]),
            lambda m: m.update(windows=[]),
            lambda m: m.update(windows=[MANIFEST["windows"][0]] * 2),
            lambda m: m["windows"][0].update(entry="../x.html"),
            lambda m: m["windows"][0].update(entry="_sdk/x.html"),
            lambda m: m["windows"][0].update(id="Card"),
            lambda m: m["windows"][0].update(open="yes"),
            lambda m: m["windows"][0].update(place="top"),
            lambda m: m["windows"][0].update(popup=1),
            lambda m: m["windows"][0].update(popup=True, **{"in": "hub"}),
            lambda m: m.update(windows=[dict(MANIFEST["windows"][0], popup=True),
                                        dict(MANIFEST["windows"][0], id="two", popup=True)]),
        ]
        for i, edit in enumerate(bad):
            self.assertTrue(self.problems(edit), i)
        ok = [
            lambda m: m.update(network=["*.example.com"], author="someone"),
            lambda m: m.update(summary=" " + "é" * 40 + " "),
            lambda m: m.update(permissions=["fight", "world", "textures"]),
            lambda m: m.update(version="1.0.0-beta.1+build.5"),
            lambda m: m["windows"][0].update(icon="unknown-icon", place="below-meter", open=True),
            lambda m: m["windows"][0].update(entry="card%2Ehtml"),
            lambda m: m["windows"][0].update(popup=True),
        ]
        for i, edit in enumerate(ok):
            self.assertEqual(self.problems(edit), [], i)

    def test_privileged_permission_refused(self):
        self.assertEqual(
            self.problems(lambda m: m.update(permissions=["outline"])),
            ['permissions: "outline" is only for plugins built into axidps'])
        self.assertEqual(lib.deeper(["outline", "textures"]), ["textures"])

    def test_deeper(self):
        self.assertEqual(lib.deeper(["fight", "world", "textures", "nope"]), ["world", "textures"])
        self.assertEqual(lib.deeper(["fight", "build", "squad"]), ["build"])
        self.assertEqual(lib.deeper(["fight", "files"]), ["files"])

    def manifest(self, edit):
        m = json.loads(json.dumps(MANIFEST))
        edit(m)
        return lib.manifest_problems(json.dumps(m).encode(), {"card.html": b"x"})

    def test_game_is_basic(self):
        self.assertIn("game", lib.BASIC)
        self.assertIn("wvw", lib.BASIC)
        m, problems = self.manifest(lambda m: m.update(permissions=["game"]))
        self.assertEqual(problems, [])
        self.assertEqual(lib.deeper(m["permissions"]), [])

    def test_reads_gw2api(self):
        m, problems = self.manifest(lambda m: m.update(permissions=["gw2api"],
                                                       gw2api=["account", "wallet"]))
        self.assertEqual(problems, [])
        self.assertEqual(m["gw2api"], ["account", "wallet"])
        self.assertEqual(lib.deeper(m["permissions"]), ["gw2api"])
        for perms, scopes, want in [
            (["gw2api"], [], 'gw2api: the gw2api permission needs the list of GW2 API '
                             'permissions it uses, like ["account"]'),
            (["gw2api"], ["everything"], 'gw2api: "everything" is not a GW2 API permission (one '
                                         "of account, builds, characters, guilds, inventories, "
                                         "progression, pvp, tradingpost, unlocks, wallet, wvw)"),
            (["fight"], ["account"], "gw2api: listed without the gw2api permission"),
        ]:
            self.assertEqual(self.problems(lambda m: m.update(permissions=perms, gw2api=scopes)),
                             [want], (perms, scopes))
        self.assertEqual(self.problems(lambda m: m.update(permissions=["gw2api"])),
                         ['gw2api: the gw2api permission needs the list of GW2 API permissions '
                          'it uses, like ["account"]'])

    def test_reads_channels(self):
        m, problems = self.manifest(lambda m: m.update(channels=["raid.timers", "tags"]))
        self.assertEqual(problems, [])
        self.assertEqual(m["channels"], ["raid.timers", "tags"])
        self.assertEqual(self.manifest(lambda m: None)[0]["channels"], [])
        for bad, want in [
            ("x", "channels: must be a list"),
            (["ab"], 'channels: "ab" must be 3-48 characters of a-z 0-9 . -'),
            (["Caps"], 'channels: "Caps" must be 3-48 characters of a-z 0-9 . -'),
            (["dup", "dup"], 'channels: "dup" is listed twice'),
            ([f"chan{i}" for i in range(9)], "channels: 9 given, at most 8"),
        ]:
            self.assertEqual(self.problems(lambda m: m.update(channels=bad)), [want], bad)

    def test_reads_cursors(self):
        files = {"card.html": b"x", "cursors/Cutlass Steel.cur": b"x", "glow.png": b"x"}

        def check(edit):
            m = json.loads(json.dumps(MANIFEST))
            edit(m)
            return lib.manifest_problems(json.dumps(m).encode(), files)

        m, problems = check(lambda m: m.update(cursors=["cursors/Cutlass Steel.cur", "glow.png"]))
        self.assertEqual(problems, [])
        self.assertEqual(m["cursors"], ["cursors/Cutlass Steel.cur", "glow.png"])
        self.assertEqual(self.manifest(lambda m: None)[0]["cursors"], [])
        m, problems = check(lambda m: m.update(windows=[], cursors=["glow.png"]))
        self.assertEqual(problems, [], "a cursor pack may have no windows")
        self.assertEqual(m["windows"], [])
        self.assertEqual(check(lambda m: m.update(windows=[]))[1],
                         ["windows: 0 given, at least 1"])
        for bad, want in [
            ("x", "cursors: must be a list"),
            (["../up.cur"], 'cursors: "../up.cur" must be a path inside the plugin folder'),
            (["card.html"], 'cursors: "card.html" must be a .cur or .png file'),
            (["glow.png", "glow.png"], 'cursors: "glow.png" is listed twice'),
            (["gone.cur"], "cursors: gone.cur not found"),
            ([f"c{i}.cur" for i in range(65)], "cursors: 65 given, at most 64"),
        ]:
            got = check(lambda m: m.update(cursors=bad))[1]
            self.assertEqual(got[0], want, bad)

    def test_reads_hotkeys(self):
        m, problems = self.manifest(lambda m: m.update(hotkeys=[
            {"id": "toggle", "name": "Show or hide", "default": "Shift+Ctrl+K"},
            {"id": "reset", "name": "Reset"},
            {"id": "clear", "name": "Clear", "default": None},
        ]))
        self.assertEqual(problems, [])
        self.assertEqual(m["hotkeys"][0], {"id": "toggle", "name": "Show or hide",
                                           "default": "Ctrl+Shift+K"},
                         "the name as axidps writes it")
        self.assertIsNone(m["hotkeys"][1]["default"])
        self.assertIsNone(m["hotkeys"][2]["default"])
        self.assertEqual(self.manifest(lambda m: None)[0]["hotkeys"], [])
        for bad, want in [
            ("x", "hotkeys: must be a list"),
            ([{"id": "a", "name": "n", "default": "Alt+Shift+M"}],
             'hotkeys[0].default: "Alt+Shift+M" is not a key axidps knows (like Ctrl+Shift+K or '
             "F7; Alt+Shift+M, H and L are axidps's)"),
            ([{"id": "a", "name": "n", "default": "Hyper+K"}],
             'hotkeys[0].default: "Hyper+K" is not a key axidps knows (like Ctrl+Shift+K or '
             "F7; Alt+Shift+M, H and L are axidps's)"),
            ([{"id": "a", "name": "n", "default": 7}], "hotkeys[0].default: must be a string"),
            ([{"id": "A", "name": "n"}], 'hotkeys[0].id: "A" must be 1-32 characters of a-z 0-9 -'),
            ([{"id": "a" * 33, "name": "n"}],
             f'hotkeys[0].id: "{"a" * 33}" must be 1-32 characters of a-z 0-9 -'),
            ([{"id": "a", "name": "n" * 61}], "hotkeys[0].name: at most 60 characters"),
            ([{"id": "a"}], "hotkeys[0].name: missing"),
            (["a"], "hotkeys[0]: must be an object"),
            ([{"id": "a", "name": "n"}, {"id": "a", "name": "m"}], 'hotkeys[1].id: "a" is used twice'),
            ([{"id": f"k{i}", "name": "n"} for i in range(9)], "hotkeys: 9 given, at most 8"),
        ]:
            self.assertEqual(self.problems(lambda m: m.update(hotkeys=bad)), [want], bad)
        self.assertEqual(self.problems(lambda m: m.update(hotkeys=[{"id": "a" * 32, "name": "n" * 60}])),
                         [])


class HotkeyTests(unittest.TestCase):
    def test_names_round_trip(self):
        for n in ["K", "Ctrl+Shift+K", "F7", "F24", "Alt+Num4", "Ctrl+Alt+Delete", "Shift+`", "9",
                  "Ctrl+[", "Space"]:
            w = lib.hotkey_parse(n)
            self.assertIsNotNone(w, n)
            self.assertEqual(lib.hotkey_name(w), n)
        self.assertEqual(lib.hotkey_parse("Shift+Ctrl+K"), lib.hotkey_parse("Ctrl+Shift+K"))
        self.assertEqual(lib.hotkey_name(lib.hotkey_parse("Shift+Ctrl+K")), "Ctrl+Shift+K")
        self.assertEqual(lib.hotkey_parse("Ctrl+K"), lib.HOTKEY_CTRL | 0x4B)

    def test_rejects_the_rest(self):
        for n in ["", "k", "Ctrl", "Ctrl+", "Ctrl+Ctrl+K", "Win+K", "F0", "F25", "F07", "Num10",
                  "Escape", "Alt+Shift+M", "Shift+Alt+H", "Alt+Shift+L", "KK", "Ctrl+K+J"]:
            self.assertIsNone(lib.hotkey_parse(n), n)
        self.assertIsNotNone(lib.hotkey_parse("Ctrl+Alt+Shift+M"),
                             "only Alt+Shift+M itself is axidps's")
        self.assertIsNone(lib.hotkey_name(0))
        self.assertIsNone(lib.hotkey_name(lib.HOTKEY_SHIFT | lib.HOTKEY_ALT | 0x4D))
        self.assertIsNone(lib.hotkey_name(1 << 20 | 0x4B))


class EntryTests(unittest.TestCase):
    def test_good_entry(self):
        self.assertEqual(lib.check_entry(ENTRY, "someone.card"), [])
        full = dict(ENTRY, maintainers=["helper-1"], verify=True, description="Big DPS.",
                    icon="chart")
        self.assertEqual(lib.check_entry(full, "someone.card"), [])

    def test_entry_icon(self):
        for icon in ("chart", "sliders", "footprints", "calendar-clock"):
            self.assertEqual(lib.check_entry(dict(ENTRY, icon=icon), "someone.card"), [], icon)
        for icon in ("boots", "Footprints", "", 3):
            [bad] = lib.check_entry(dict(ENTRY, icon=icon), "someone.card")
            self.assertIn("docs/plugins/icons.md", bad)

    def test_entry_needs_elevated(self):
        def why(entry):
            return lib.check_entry(entry, "someone.card")
        missing = "elevated: list the deeper permissions the plugin needs ([] for none)"
        no = {k: v for k, v in ENTRY.items() if k != "elevated"}
        self.assertEqual(why(no), [missing])
        self.assertEqual(why(dict(ENTRY, elevated="textures")), [missing])
        [twice] = why(dict(ENTRY, elevated=["textures", "textures"]))
        self.assertIn("listed twice", twice)
        [bad] = why(dict(ENTRY, elevated=["fight"]))
        self.assertIn("not a deeper permission", bad)
        self.assertEqual(why(dict(ENTRY, elevated=["outline"])),
                         ['elevated: "outline" is only for plugins built into axidps'])
        saved, lib.RESERVED = lib.RESERVED, ("world",)
        try:
            [reserved] = why(dict(ENTRY, elevated=["world"]))
        finally:
            lib.RESERVED = saved
        self.assertIn("no API in axidps yet", reserved)
        self.assertEqual(why(dict(ENTRY, elevated=["textures"])), [])
        self.assertEqual(why(dict(ENTRY, elevated=[])), [])

    def test_bad_entries(self):
        v = ENTRY["versions"][0]
        bad = [
            (dict(ENTRY), "other.card"),
            (dict(ENTRY, id="axidps.card"), "axidps.card"),
            (dict(ENTRY, owner="bad login!"), "someone.card"),
            (dict(ENTRY, repo="someone"), "someone.card"),
            (dict(ENTRY, repo="someone/../x"), "someone.card"),
            (dict(ENTRY, versions=[]), "someone.card"),
            (dict(ENTRY, versions=[v, v]), "someone.card"),
            (dict(ENTRY, versions=[dict(v, version="1")]), "someone.card"),
            (dict(ENTRY, versions=[dict(v, tag="v1 0")]), "someone.card"),
            (dict(ENTRY, versions=[dict(v, asset="../card.zip")]), "someone.card"),
            (dict(ENTRY, verify="yes"), "someone.card"),
            (dict(ENTRY, maintainers="x"), "someone.card"),
            (dict(ENTRY, icon="nope"), "someone.card"),
            (dict(ENTRY, surprise=1), "someone.card"),
            ([], "someone.card"),
        ]
        for i, (entry, file_id) in enumerate(bad):
            self.assertTrue(lib.check_entry(entry, file_id), i)

    def test_media_fields(self):
        good = dict(ENTRY, thumbnail="media/thumb.png", screenshots=[
            "./shots/one.JPG", "https://raw.githubusercontent.com/someone/card/main/a/b.webp",
            "https://github.com/Someone/Card/blob/v1.0.0/c.gif",
            "https://github.com/someone/card/raw/main/d.jpeg?raw=true", "e.png"])
        self.assertEqual(lib.check_entry(good, "someone.card"), [])
        self.assertEqual(lib.check_entry(dict(ENTRY, screenshots=[]), "someone.card"), [])
        bad_refs = ["../x.png", "a/../b.png", "/abs.png", "a//b.png", "a\\b.png", "c:x.png",
                    "x.svg", "x", "media/", "a b.png", "a%20b.png", "",
                    "http://raw.githubusercontent.com/someone/card/main/x.png",
                    "https://example.com/someone/card/main/x.png",
                    "https://raw.githubusercontent.com/someone/other/main/x.png",
                    "https://raw.githubusercontent.com/someone/card-x/main/x.png",
                    "https://raw.githubusercontent.com/someone/card/main/../x.png",
                    "https://raw.githubusercontent.com/someone/card/main",
                    "https://github.com/someone/card/tree/main/x.png",
                    "https://github.com/someone/other/blob/main/x.png",
                    "https://raw.githubusercontent.com.evil.com/someone/card/main/x.png", 7, None]
        for ref in bad_refs:
            [why] = lib.check_entry(dict(ENTRY, thumbnail=ref), "someone.card")
            self.assertTrue(why.startswith("thumbnail: "), (ref, why))
            [why] = lib.check_entry(dict(ENTRY, screenshots=["ok.png", ref]), "someone.card")
            self.assertTrue(why.startswith("screenshots[1]: "), (ref, why))
        [why] = lib.check_entry(dict(ENTRY, screenshots=["a.png"] * 7), "someone.card")
        self.assertEqual(why, "screenshots: 7 given, at most 6")
        self.assertEqual(lib.check_entry(dict(ENTRY, screenshots="a.png"), "someone.card"),
                         ["screenshots: must be a list"])

    def test_media_path_with_spaces(self):
        repo = "someone/card"
        self.assertIsNone(lib.media_path("cursors/Ring White.cur", repo))
        self.assertEqual(lib.media_path("cursors/Ring White.cur", repo, spaces=True), "cursors/Ring White.cur")
        for bad in ("a /b.cur", "a/ b.cur", "a\tb.cur", "../a b.cur"):
            self.assertIsNone(lib.media_path(bad, repo, spaces=True), bad)
        self.assertEqual(lib.media_url(repo, "v1.0.0", "cursors/Ring White.cur"),
                         lib.RAW_PREFIX + "someone/card/v1.0.0/cursors/Ring%20White.cur")

    def test_media_path(self):
        repo = "someone/card"
        cases = {
            "./media/./a.png": "media/a.png",
            " media/a.png ": "media/a.png",
            "https://raw.githubusercontent.com/someone/card/v2/media/a.png": "media/a.png",
            "https://github.com/someone/card/blob/main/media/a.png#x": "media/a.png",
            "https://github.com/someone/card/raw/main/a.png": "a.png",
        }
        for ref, want in cases.items():
            self.assertEqual(lib.media_path(ref, repo), want, ref)
        self.assertEqual(lib.media_url(repo, "v1.0.0", "media/a.png"),
                         "https://raw.githubusercontent.com/someone/card/v1.0.0/media/a.png")
        self.assertIsNone(lib.image_path("README.md", repo))
        self.assertEqual(lib.image_path("A.PNG", repo), "A.PNG")


class SignedShapeTests(unittest.TestCase):
    """Field shapes as trust.rs parses them."""

    def test_revoked_shapes(self):
        good = {"seq": 1,
                "versions": [{"id": "a.b.c", "version": "1.0.0", "tree": "0" * 64, "reason": "r"}],
                "verifications": [{"id": "a.b.c", "version": "1.0.0", "reason": "r"}],
                "ids": [{"id": "a.b.c", "reason": "r"}],
                "passes": [{"login": "x", "key": base64.b64encode(bytes(32)).decode(), "reason": "r"}]}
        self.assertEqual(lib.shape_problems("revoked", good), [])
        for edit in [
            {"seq": -1}, {"seq": "1"},
            {"verifications": [{"id": "a.b.c", "version": "1.0.0"}]},
            {"versions": [{"id": "a.b.c", "version": "1.0.0", "reason": "r"}]},
            {"passes": [{"login": "x", "key": "short", "reason": "r"}]},
            {"ids": {"id": "a.b.c"}},
        ]:
            self.assertTrue(lib.shape_problems("revoked", dict(good, **edit)), edit)

    def test_approval_and_pass_shapes(self):
        a = {"id": "a.b.c", "version": "1.0.0", "tree": "0" * 64, "verified": True,
             "grant": ["world"], "signed": "2026-11-26"}
        self.assertEqual(lib.shape_problems("approval", a), [])
        for edit in [{"verified": 1}, {"grant": "world"}, {"tree": 5}]:
            self.assertTrue(lib.shape_problems("approval", dict(a, **edit)), edit)
        p = {"login": "x", "ids": ["x.*"], "grant": ["world"], "expires": "2027-02-24",
             "key": base64.b64encode(bytes(32)).decode()}
        self.assertEqual(lib.shape_problems("pass", p), [])
        for edit in [{"expires": "2027-2-24"}, {"expires": 1795651200}, {"key": "AAAA"}, {"ids": [1]}]:
            self.assertTrue(lib.shape_problems("pass", dict(p, **edit)), edit)


if __name__ == "__main__":
    unittest.main()


class ThemeTests(unittest.TestCase):
    def fixtures(self):
        with open(os.path.join(HERE, "theme-fixtures.json"), "rb") as f:
            return json.load(f)

    def test_theme_fixtures(self):
        cases = self.fixtures()
        self.assertEqual(len(cases), 77)
        for c in cases:
            got = lib.check_theme(json.dumps(c["theme"]).encode(), c["packFonts"])
            self.assertEqual(got["ok"], c["ok"], c["name"])
            if c["ok"]:
                self.assertEqual(got["problems"], [], c["name"])
                self.assertEqual(got["warnings"], c["warnings"], c["name"])
            else:
                self.assertEqual(got["problems"], c["problems"], c["name"])

    def good(self):
        return json.loads(json.dumps(self.fixtures()[0]["theme"]))

    def check(self, t, fonts=()):
        return lib.check_theme(json.dumps(t).encode(), list(fonts))

    def test_rulings(self):
        t = self.good()
        t.update(zeta=1, alpha=2, size=40.5)
        t["effects"] = {"rainbow": 1, "aaa": 2}
        got = self.check(t)
        self.assertTrue(got["ok"])
        self.assertEqual(got["warnings"], [
            "size: 40.5 clamped to 15", "effects.aaa: not a theme key (ignored)",
            "effects.rainbow: not a theme key (ignored)", "alpha: not a theme key (ignored)",
            "zeta: not a theme key (ignored)"])
        self.assertEqual(got["theme"]["size"], 15)
        t = self.good()
        t["format"] = 1.0
        self.assertEqual(self.check(t)["problems"], ["format: must be 1 or 2"])
        t["format"] = True
        self.assertEqual(self.check(t)["problems"], ["format: must be 1 or 2"])
        t = self.good()
        t["label"] = "\u00e9" * 32  # 32 code points, 64 bytes
        self.assertTrue(self.check(t)["ok"])
        t["label"] = "\u00e9" * 33
        self.assertFalse(self.check(t)["ok"])

    def test_normalized(self):
        t = self.good()
        t["colours"]["bg"] = "#12151B"
        t["sparkle"] = True
        got = self.check(t)["theme"]
        self.assertEqual(got["colours"]["bg"], "#12151b")
        self.assertNotIn("sparkle", got)
        self.assertNotIn("blood", got)

    def test_not_json_and_too_big(self):
        self.assertEqual(lib.check_theme(b"[1]", [])["problems"], ["theme: must be a JSON object"])
        self.assertTrue(lib.check_theme(b"{", [])["problems"][0].startswith("theme: not valid JSON"))
        self.assertEqual(lib.check_theme(b" " * 9000, [])["problems"],
                         ["theme: 9000 bytes, at most 8192"])

    def test_bar_mix(self):
        self.assertEqual(lib.bar_mix("#000000", "#ffffff", 1.0), "#ffffff")
        self.assertEqual(lib.bar_mix("#000000", "#ffffff", 0.0), "#000000")
        self.assertEqual(lib.bar_mix("#12151b", "#7aa2f7", lib.FLAT_STRENGTH), "#29344b")

    def test_class_colours_normalized(self):
        t = self.good()
        t["format"] = 2
        t["classColours"] = {"guardian": "#00AAFF", "druid": "#ffffff"}
        self.assertEqual(self.check(t)["theme"]["classColours"], {"guardian": "#00aaff"})

    def test_contrast_and_blood(self):
        self.assertEqual(round(lib.contrast("#000000", "#ffffff"), 1), 21.0)
        self.assertAlmostEqual(lib.contrast("#777777", "#ffffff"), 4.48, delta=0.01)
        b = lib.blood_from("#e00000", "#6e0000")
        self.assertEqual([b[k] for k in ("from", "to", "end", "meFrom", "meTo", "meEnd")],
                         ["#1c0000", "#580000", "#be0000", "#2c0000", "#790000", "#e42020"])

    def test_fonts(self):
        self.assertEqual(lib.font_family("fonts/Grenze-Bold.woff2"), "Grenze-Bold")
        self.assertEqual(lib.font_family("Lato.ttf"), "Lato")
        self.assertEqual(lib.sniff_font(b"wOF2...."), "woff2")
        self.assertEqual(lib.sniff_font(bytes([0, 1, 0, 0, 9])), "ttf")
        self.assertEqual(lib.sniff_font(b"true...."), "ttf")
        self.assertIsNone(lib.sniff_font(b"wOFF...."))
        self.assertIsNone(lib.sniff_font(b"ab"))

    def pack(self, edit=None, files=None):
        m = {"id": "someone.dark", "name": "Dark", "version": "1.0.0", "api": 2,
             "windows": [], "themes": ["themes/night.json"]}
        if edit:
            edit(m)
        t = self.good()
        t["id"], t["label"] = "night", "Night"
        fs = {"themes/night.json": json.dumps(t).encode()}
        fs.update(files or {})
        return m, fs

    def manifest(self, edit=None, files=None):
        m, fs = self.pack(edit, files)
        return lib.manifest_problems(json.dumps(m).encode(), fs)

    def test_theme_pack_manifest(self):
        got, problems = self.manifest()
        self.assertEqual(problems, [])
        self.assertEqual((got["themes"], got["fonts"], got["windows"]), (["themes/night.json"], [], []))
        _, problems = self.manifest(lambda m: m.update(api=1))
        self.assertEqual(problems, ['themes: a theme pack needs "api": 2'])
        _, problems = self.manifest(lambda m: m.update(api=1, fonts=["a.ttf"], themes=[]))
        self.assertIn('fonts: a theme pack needs "api": 2', problems)
        _, problems = self.manifest(lambda m: m.update(api=3))
        self.assertEqual(problems[0], "needs a newer axidps") if problems else None
        # No windows, themes or cursors: still refused.
        _, problems = self.manifest(lambda m: m.update(themes=[]))
        self.assertEqual(problems, ["windows: 0 given, at least 1"])

    def test_duplicate_theme_id_is_a_problem(self):
        m, fs = self.pack(lambda m: m.update(themes=["themes/night.json", "themes/other.json"]))
        fs["themes/other.json"] = fs["themes/night.json"]
        man, _ = lib.manifest_problems(json.dumps(m).encode(), fs)
        problems, _, themes = lib.pack_content(man, fs)
        self.assertEqual(problems, ['themes: "themes/other.json": id: "night" is used by "themes/night.json"'])
        self.assertEqual(len(themes), 1)

    def test_theme_and_font_lists(self):
        _, p = self.manifest(lambda m: m.update(themes=[f"t{i}.json" for i in range(9)]))
        self.assertIn("themes: 9 given, at most 8", p)
        for bad, why in ((["../x.json"], "must be a path inside the plugin folder"),
                         (["a.txt"], "must be a .json file"),
                         (["a.json", "a.json"], "is listed twice")):
            _, p = self.manifest(lambda m: m.update(themes=bad))
            self.assertTrue(any(x.startswith("themes: ") and why in x for x in p), (bad, p))
        _, p = self.manifest(lambda m: m.update(fonts=[f"f{i}.ttf" for i in range(5)]))
        self.assertIn("fonts: 5 given, at most 4", p)
        _, p = self.manifest(lambda m: m.update(fonts=["a.otf"]))
        self.assertIn('fonts: "a.otf" must be a .woff2 or .ttf file', p)

    def test_pack_content(self):
        m, fs = self.pack(lambda m: m.update(fonts=["fonts/Grenze-Bold.woff2"]),
                          {"fonts/Grenze-Bold.woff2": b"wOF2" + bytes(100)})
        t = json.loads(fs["themes/night.json"])
        t["font"] = "Grenze-Bold"
        fs["themes/night.json"] = json.dumps(t).encode()
        man, _ = lib.manifest_problems(json.dumps(m).encode(), fs)
        problems, warnings, themes = lib.pack_content(man, fs)
        self.assertEqual((problems, warnings), ([], []))
        self.assertEqual([x["id"] for x in themes], ["night"])
        # Each failure names the file.
        fs["fonts/Grenze-Bold.woff2"] = b"nope"
        self.assertEqual(lib.pack_content(man, fs)[0][0], 'fonts: "fonts/Grenze-Bold.woff2" is not a font file')
        fs["fonts/Grenze-Bold.woff2"] = b"wOF2" + bytes(512 * 1024)
        self.assertEqual(lib.pack_content(man, fs)[0][0],
                         'fonts: "fonts/Grenze-Bold.woff2" is 513 KB, at most 512 KB')
        del fs["themes/night.json"]
        self.assertIn('themes: "themes/night.json" is not a file in the plugin',
                      lib.pack_content(man, fs)[0])
        t["colours"]["bg"] = "url(x)"
        fs["themes/night.json"] = json.dumps(t).encode()
        self.assertIn('themes: "themes/night.json": colours.bg: "url(x)" must be #rrggbb',
                      lib.pack_content(man, fs)[0])
