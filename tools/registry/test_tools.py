"""Tests for build_index.py, owner.py (approve / pass / revoke) and pr_check.py's decisions.

Run: python3 -I -m unittest discover tools/registry
"""

import base64
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

import build_index
import lib
import owner
import pr_check
from test_lib import ENTRY, SEED7, good_files, seed_pem, zip_of

APPROVER_PUB = lib.raw_public(lib.public_pem(SEED7))
B64_APPROVER = base64.b64encode(APPROVER_PUB).decode()
TODAY = "2026-11-26"


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else json.dumps(data, indent=2).encode())


class Registry:
    """A registry checkout and a folder of mirrored zips, in temp folders."""

    def __init__(self, test):
        self.root = tempfile.mkdtemp()
        self.packages = tempfile.mkdtemp()
        test.addCleanup(lambda: [__import__("shutil").rmtree(d) for d in (self.root, self.packages)])
        write(os.path.join(self.root, "keys/approvers.txt"), f"# approvers\n{B64_APPROVER}\n".encode())
        write(os.path.join(self.root, "revoked.json"),
              {"seq": 0, "versions": [], "verifications": [], "ids": [], "passes": []})
        self.remote = {}  # url: bytes, what raw.githubusercontent.com serves
        self.fetched = []

    def fetch(self, url, limit):
        self.fetched.append(url)
        data = self.remote.get(url)
        return None if data is None else data[:limit + 1]

    def entry(self, entry):
        write(os.path.join(self.root, f"plugins/{entry['id']}.json"), entry)

    def package(self, pid, version, files):
        data = zip_of(files)
        write(os.path.join(self.packages, lib.mirror_tag(pid, version) + ".zip"), data)
        return data

    def signed(self, rel, kind, body, key=SEED7):
        obj = lib.sign(kind, body, key)
        write(os.path.join(self.root, rel), obj)
        return obj

    def build(self, generated="2026-11-26T12:00:00Z", **kw):
        kw.setdefault("listed", {})
        return build_index.build(self.root, self.packages, generated, fetch=self.fetch, **kw)


class BuildIndexTests(unittest.TestCase):
    def setUp(self):
        self.r = Registry(self)
        self.files = good_files({"author": "Someone", "permissions": ["fight", "world"],
                                 "windows": [{"id": "card", "title": "Card", "entry": "card.html",
                                              "icon": "chart"}]})
        self.r.entry(dict(ENTRY, description="Big numbers.",
                          versions=ENTRY["versions"] + [{"version": "1.1.0", "tag": "v1.1.0",
                                                          "asset": "card.zip"}]))
        self.zip = self.r.package("someone.card", "1.0.0", self.files)

    def test_listing_shape(self):
        index, warnings = self.r.build()
        self.assertEqual(index["generated"], "2026-11-26T12:00:00Z")
        [listing] = index["plugins"]
        self.assertEqual(set(listing), {"id", "name", "author", "description", "icon", "repo",
                                        "elevated", "versions", "popularity"})
        self.assertEqual((listing["id"], listing["name"], listing["author"], listing["icon"],
                          listing["repo"], listing["description"]),
                         ("someone.card", "Card", "Someone", "chart", "someone/card",
                          "Big numbers."))
        [v] = listing["versions"]
        self.assertEqual(v, {
            "version": "1.0.0",
            "url": "https://github.com/darkharasho/axidps-plugins/releases/download/"
                   "someone.card@1.0.0/someone.card-1.0.0.zip",
            "sha256": lib.sha256_hex(self.zip), "tree": lib.tree_hash(self.files),
            "permissions": ["fight", "world"], "network": ["api.example.com"], "api": 1,
            "contents": {"windows": 1, "cursors": 0, "fonts": 0, "themes": []}})
        self.assertTrue(v["url"].startswith(lib.PACKAGE_PREFIX))
        # 1.1.0 has no mirrored zip yet: left out, with a warning.
        self.assertTrue(any("1.1.0" in w for w in warnings), warnings)

    def test_signed_items_are_copied_only_if_they_verify(self):
        tree = lib.tree_hash(self.files)
        good = self.r.signed("approvals/someone.card/1.0.0.json", "approval",
                             {"id": "someone.card", "version": "1.0.0", "tree": tree,
                              "verified": True, "grant": ["world"], "signed": TODAY})
        self.r.signed("approvals/someone.card/1.1.0.json", "approval",
                      {"id": "someone.card", "version": "1.1.0", "tree": tree,
                       "verified": True, "grant": [], "signed": TODAY}, key=seed_pem([8] * 32))
        bad = dict(good, grant=["world", "squad"])
        write(os.path.join(self.r.root, "approvals/someone.card/0.9.0.json"), bad)
        # A file whose path disagrees with what it signs isn't copied either.
        write(os.path.join(self.r.root, "approvals/other.card/1.0.0.json"), good)
        p = self.r.signed("passes/someone.json", "pass",
                          {"login": "someone", "ids": ["someone.*"], "grant": ["world"],
                           "expires": "2027-02-24", "key": B64_APPROVER})
        rev = self.r.signed("revoked.json", "revoked",
                            {"seq": 2, "versions": [], "ids": [], "passes": [],
                             "verifications": [{"id": "x.y.z", "version": "1.0.0", "reason": "r"}]})
        index, warnings = self.r.build()
        self.assertEqual(index["approvals"], [good])
        self.assertEqual(index["passes"], [p])
        self.assertEqual(index["revoked"], rev)
        self.assertEqual(sum("refused" in w for w in warnings), 3, warnings)

    def test_unsigned_revoked_is_left_out(self):
        index, warnings = self.r.build()
        self.assertIsNone(index["revoked"])
        self.assertEqual((index["approvals"], index["passes"]), ([], []))

    def test_a_package_that_fails_its_checks_isnt_listed(self):
        self.r.package("someone.card", "1.0.0", good_files({"version": "9.9.9"}))
        index, warnings = self.r.build()
        self.assertEqual(index["plugins"], [])
        self.assertTrue(any("9.9.9" in w for w in warnings), warnings)

    def test_axidps_ids_and_bad_entries_are_skipped(self):
        self.r.entry(dict(ENTRY, id="axidps.card"))
        write(os.path.join(self.r.root, "plugins/broken.json"), b"{nope")
        index, warnings = self.r.build()
        self.assertEqual([l["id"] for l in index["plugins"]], ["someone.card"])
        # The two entries, 1.1.0 not mirrored, and the unsigned revoked.json stub.
        self.assertEqual(len(warnings), 4, warnings)

    def test_newest_version_names_the_listing(self):
        self.r.package("someone.card", "1.1.0", good_files({"name": "Card Two", "version": "1.1.0"}))
        [listing] = self.r.build()[0]["plugins"]
        self.assertEqual([v["version"] for v in listing["versions"]], ["1.0.0", "1.1.0"])
        self.assertEqual((listing["name"], listing["author"], listing["icon"]),
                         ("Card Two", "someone", "plug"))

    def test_rendered_bytes_sign_and_keep_the_old_time_when_nothing_changed(self):
        index, _ = self.r.build()
        data = build_index.render(index)
        self.assertTrue(data.isascii() and data.endswith(b"\n"))
        sig = lib.sign_bytes(lib.INDEX_PREFIX, data, SEED7)
        self.assertTrue(lib.verify_bytes(lib.INDEX_PREFIX, data, sig, [APPROVER_PUB]))
        later, _ = self.r.build(generated="2026-11-27T00:00:00Z")
        self.assertEqual(build_index.render(build_index.keep_time(later, data)), data)
        self.r.entry(dict(ENTRY, description="Changed."))
        changed, _ = self.r.build(generated="2026-11-27T00:00:00Z")
        self.assertEqual(build_index.keep_time(changed, data)["generated"], "2026-11-27T00:00:00Z")
        self.assertEqual(build_index.keep_time(changed, b"not json")["generated"],
                         "2026-11-27T00:00:00Z")


    def test_index_carries_elevated(self):
        self.r.entry(dict(ENTRY, elevated=["textures"]))
        index, _ = self.r.build()
        [listing] = index["plugins"]
        self.assertEqual(listing["elevated"], ["textures"])


RAW = "https://raw.githubusercontent.com/someone/card/v1.0.0/"


def media(url, data):
    return {"url": url, "sha256": lib.sha256_hex(data), "size": len(data)}


class MediaTests(unittest.TestCase):
    def setUp(self):
        self.r = Registry(self)
        self.r.package("someone.card", "1.0.0", good_files())

    def entry(self, **fields):
        self.r.entry(dict(ENTRY, **fields))

    def serve(self, path, data):
        self.r.remote[RAW + path] = data
        return data

    def test_thumbnail_screenshots_and_readme(self):
        thumb = self.serve("media/thumb.png", b"\x89PNG thumb")
        one = self.serve("shots/one.jpg", b"jpg one")
        two = self.serve("b.webp", b"webp two")
        readme = self.serve("README.md", b"# Card\n![Shot](shots/one.jpg)\n")
        self.entry(thumbnail="media/thumb.png", screenshots=[
            "./shots/one.jpg", "https://github.com/someone/card/blob/main/b.webp"])
        index, warnings = self.r.build()
        [listing] = index["plugins"]
        self.assertEqual(listing["thumbnail"], media(RAW + "media/thumb.png", thumb))
        self.assertEqual(listing["screenshots"], [media(RAW + "shots/one.jpg", one),
                                                  media(RAW + "b.webp", two)])
        self.assertEqual(listing["readme"], dict(
            media(RAW + "README.md", readme),
            images={"shots/one.jpg": media(RAW + "shots/one.jpg", one)}))
        self.assertTrue(all(u.startswith(lib.RAW_PREFIX) for u in self.r.fetched))
        self.assertEqual(len(self.r.fetched), len(set(self.r.fetched)), "each file once")
        # The fields survive render(): what the client parses.
        self.assertEqual(json.loads(build_index.render(index))["plugins"][0], listing)

    def test_media_comes_from_the_newest_listed_tag(self):
        self.r.entry(dict(ENTRY, thumbnail="t.png", versions=ENTRY["versions"] + [
            {"version": "1.1.0", "tag": "v1.1.0", "asset": "card.zip"}]))
        self.r.package("someone.card", "1.1.0", good_files({"version": "1.1.0"}))
        new = b"new thumb"
        self.r.remote["https://raw.githubusercontent.com/someone/card/v1.1.0/t.png"] = new
        self.serve("t.png", b"old thumb")
        [listing] = self.r.build()[0]["plugins"]
        self.assertEqual(listing["thumbnail"]["sha256"], lib.sha256_hex(new))

    def test_missing_or_oversize_thumbnail_or_screenshot_skips_the_entry(self):
        self.entry(thumbnail="t.png")
        index, warnings = self.r.build()
        self.assertEqual(index["plugins"], [])
        self.assertTrue(any("plugins/someone.card.json skipped: thumbnail: t.png isn't in"
                            in w for w in warnings), warnings)
        self.serve("t.png", b"x")
        self.serve("big.png", bytes(lib.MAX_IMAGE + 1))
        self.entry(thumbnail="t.png", screenshots=["big.png"])
        index, warnings = self.r.build()
        self.assertEqual(index["plugins"], [])
        self.assertTrue(any("screenshots[0]: big.png is more than" in w for w in warnings),
                        warnings)
        self.serve("big.png", bytes(lib.MAX_IMAGE))  # exactly the cap is fine
        [listing] = self.r.build()[0]["plugins"]
        self.assertEqual(listing["screenshots"][0]["size"], lib.MAX_IMAGE)

    def test_no_media_no_fields(self):
        self.entry()
        [listing] = self.r.build()[0]["plugins"]
        self.assertFalse({"thumbnail", "screenshots", "readme"} & set(listing))

    def test_oversize_or_binary_readme_is_left_out(self):
        self.entry()
        self.serve("README.md", b"x" * (lib.MAX_README + 1))
        [listing], warnings = (lambda i, w: (i["plugins"], w))(*self.r.build())
        self.assertNotIn("readme", listing)
        self.assertTrue(any("README.md left out" in w for w in warnings), warnings)
        self.serve("README.md", b"\xff\xfe")
        self.assertNotIn("readme", self.r.build()[0]["plugins"][0])
        self.serve("README.md", b"x" * lib.MAX_README)
        self.assertEqual(self.r.build()[0]["plugins"][0]["readme"]["size"], lib.MAX_README)

    def test_readme_images(self):
        self.entry()
        a = self.serve("img/a.png", b"a")
        b = self.serve("b.gif", b"b")
        c = self.serve("deep/c.jpeg", b"c")
        self.serve("big.png", bytes(lib.MAX_IMAGE + 1))
        self.serve("logo.svg", b"<svg/>")
        text = "\n".join([
            "# Card",
            "![A](img/a.png) and again ![A2](./img/a.png \"title\")",
            "![B](< b.gif >)",
            "![C](https://raw.githubusercontent.com/Someone/card/main/deep/c.jpeg 'c')",
            "![C2](https://github.com/someone/card/blob/v0.9/deep/c.jpeg)",
            "![other host](https://example.com/x.png)",
            "![other repo](https://raw.githubusercontent.com/someone/other/main/img/a.png)",
            "![data](data:image/png;base64,AAAA)",
            "![svg](logo.svg)",
            "![up](../img/a.png)",
            "![missing](nope.png)",
            "![big](big.png)",
            "[not an image](img/a.png)",
            "```",
            "![in code](img/a.png?code)",
            "```",
        ])
        readme = self.serve("README.md", text.encode())
        index, warnings = self.r.build()
        [listing] = index["plugins"]
        self.assertEqual(listing["readme"], dict(media(RAW + "README.md", readme), images={
            "img/a.png": media(RAW + "img/a.png", a),
            "./img/a.png": media(RAW + "img/a.png", a),
            "b.gif": media(RAW + "b.gif", b),
            "https://raw.githubusercontent.com/Someone/card/main/deep/c.jpeg":
                media(RAW + "deep/c.jpeg", c),
            "https://github.com/someone/card/blob/v0.9/deep/c.jpeg": media(RAW + "deep/c.jpeg", c),
        }))
        self.assertTrue(any("README image nope.png left out" in w for w in warnings), warnings)
        self.assertTrue(any("README image big.png left out" in w for w in warnings), warnings)
        self.assertNotIn(RAW + "logo.svg", self.r.fetched)

    def test_readme_images_are_capped(self):
        self.entry()
        for n in range(lib.MAX_README_IMAGES + 3):
            self.serve(f"{n}.png", b"%d" % n)
        self.serve("README.md", "".join(
            f"![{n}]({n}.png)\n" for n in range(lib.MAX_README_IMAGES + 3)).encode())
        index, warnings = self.r.build()
        images = index["plugins"][0]["readme"]["images"]
        self.assertEqual(list(images), [f"{n}.png" for n in range(lib.MAX_README_IMAGES)])

    def test_a_failed_fetch_stops_the_build(self):
        self.entry()

        def broken(url, limit):
            raise build_index.FetchError(f"{url}: HTTP 500")
        with self.assertRaises(build_index.FetchError):
            build_index.build(self.r.root, self.r.packages, "2026-11-26T12:00:00Z", fetch=broken,
                              listed={})

    def test_http_fetch_only_goes_to_raw_githubusercontent(self):
        with self.assertRaises(build_index.FetchError):
            build_index.http_fetch("https://example.com/x.png", 10)


class ThemePackIndexTests(unittest.TestCase):
    def setUp(self):
        self.r = Registry(self)
        t = json.loads(json.dumps(json.load(open(os.path.join(os.path.dirname(
            os.path.abspath(__file__)), "theme-fixtures.json")))[0]["theme"]))
        t.update(id="night", label="Night", font="Grenze-Bold")
        self.theme = t
        self.manifest = {"id": "someone.card", "name": "Night", "version": "1.0.0", "api": 2,
                         "windows": [], "themes": ["themes/night.json"],
                         "fonts": ["fonts/Grenze-Bold.woff2"]}
        self.files = [("axidps-plugin.json", json.dumps(self.manifest).encode()),
                      ("themes/night.json", json.dumps(t).encode()),
                      ("fonts/Grenze-Bold.woff2", b"wOF2" + bytes(64))]

    def entry(self, **fields):
        self.r.entry(dict(ENTRY, **fields))
        self.r.package("someone.card", "1.0.0", self.files)
        index, warnings = self.r.build()
        # The Registry stub's revoked.json isn't signed; that warning is not what these test.
        return index, [w for w in warnings if not w.startswith("revoked.json")]

    def test_build_index_contents(self):
        index, warnings = self.entry()
        self.assertEqual(warnings, [])
        [listing] = index["plugins"]
        self.assertEqual(listing["icon"], "palette")
        [v] = listing["versions"]
        self.assertEqual(v["api"], 2)
        self.assertEqual(v["contents"], {"windows": 0, "cursors": 0, "fonts": 1,
                                         "themes": [self.theme]})

    def test_icon_fallbacks(self):
        index, _ = self.entry(icon="sparkles")
        self.assertEqual(index["plugins"][0]["icon"], "sparkles")
        m = dict(self.manifest, themes=[], fonts=[], cursors=["c.png"])
        self.files = [("axidps-plugin.json", json.dumps(m).encode()), ("c.png", b"x")]
        index, _ = self.entry()
        self.assertEqual(index["plugins"][0]["icon"], "mouse-pointer")
        self.assertEqual(index["plugins"][0]["versions"][0]["contents"],
                         {"windows": 0, "cursors": 1, "fonts": 0, "themes": []})

    def test_a_bad_theme_keeps_the_version_out(self):
        self.theme["colours"]["bg"] = "url(x)"
        self.files[1] = ("themes/night.json", json.dumps(self.theme).encode())
        index, warnings = self.entry()
        self.assertEqual(index["plugins"], [])
        self.assertTrue(any('themes: "themes/night.json": colours.bg' in w for w in warnings), warnings)

    def test_cursor_media(self):
        cur = b"\0\0\2\0 a cursor file"
        png = b"\x89PNG\r\n\x1a\nraw"
        m = dict(self.manifest, themes=[], fonts=[], cursors=["cur/a.cur", "cur/b.png"])
        self.files = [("axidps-plugin.json", json.dumps(m).encode()), ("cur/a.cur", cur),
                      ("cur/b.png", png)]
        base = lib.RAW_PREFIX + "someone/card/v1.0.0/"
        self.r.remote[base + "cur/a.cur"] = cur
        self.r.remote[base + "cur/b.png"] = png
        index, warnings = self.entry()
        self.assertEqual(warnings, [])
        self.assertEqual(index["plugins"][0]["cursor_media"], [
            {"url": base + "cur/a.cur", "sha256": lib.sha256_hex(cur), "size": len(cur)},
            {"url": base + "cur/b.png", "sha256": lib.sha256_hex(png), "size": len(png)}])

    def test_cursor_media_with_spaces_in_the_file_name(self):
        cur = b"\0\0\2\0 a cursor file"
        m = dict(self.manifest, themes=[], fonts=[], cursors=["cursors/Ring White.cur"])
        self.files = [("axidps-plugin.json", json.dumps(m).encode()), ("cursors/Ring White.cur", cur)]
        url = lib.RAW_PREFIX + "someone/card/v1.0.0/cursors/Ring%20White.cur"
        self.r.remote[url] = cur
        index, warnings = self.entry()
        self.assertEqual(warnings, [])
        self.assertEqual(index["plugins"][0]["cursor_media"],
                         [{"url": url, "sha256": lib.sha256_hex(cur), "size": len(cur)}])

    def test_cursor_media_is_at_most_six(self):
        names = [f"c{i}.png" for i in range(8)]
        m = dict(self.manifest, themes=[], fonts=[], cursors=names)
        self.files = [("axidps-plugin.json", json.dumps(m).encode())] + [(n, b"x") for n in names]
        for n in names:
            self.r.remote[lib.RAW_PREFIX + "someone/card/v1.0.0/" + n] = b"\x89PNG"
        index, _ = self.entry()
        self.assertEqual(len(index["plugins"][0]["cursor_media"]), 6)

    def test_no_cursor_media_for_a_plugin_without_cursors(self):
        index, _ = self.entry()
        self.assertNotIn("cursor_media", index["plugins"][0])


class IndexFixtureTests(unittest.TestCase):
    def test_the_host_fixture_has_media_and_verifies(self):
        import index_fixture
        out = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, out)
        index, warnings = index_fixture.make(out, index_key=SEED7, approver_key=seed_pem([8] * 32))
        self.assertEqual(warnings, [])
        with open(os.path.join(out, "index.json"), "rb") as f:
            data = f.read()
        with open(os.path.join(out, "index.json.sig"), encoding="ascii") as f:
            sig = f.read().strip()
        self.assertTrue(lib.verify_bytes(lib.INDEX_PREFIX, data, sig, [APPROVER_PUB]))
        [listing] = json.loads(data)["plugins"]
        self.assertEqual(len(listing["screenshots"]), 2)
        self.assertEqual(set(listing["readme"]["images"]), {"media/shot1.png", "./media/logo.png"})
        for m in [listing["thumbnail"], *listing["screenshots"], listing["readme"],
                  *listing["readme"]["images"].values()]:
            path = m["url"][len(lib.media_url("someone/hello", "v1.0.0", "")):]
            with open(os.path.join(out, "repo", path), "rb") as f:
                self.assertEqual(media(m["url"], f.read()), {k: m[k] for k in ("url", "sha256", "size")})
        self.assertEqual((len(index["approvals"]), len(index["passes"])), (1, 1))
        self.assertEqual(index["revoked"]["seq"], 1)


class StandingTests(unittest.TestCase):
    BODY = {"id": "someone.card", "grant": ["textures"], "signed": TODAY}

    def test_standing_shape(self):
        self.assertEqual(lib.shape_problems("standing", self.BODY), [])
        why = lib.shape_problems("standing", {"id": "someone.card", "signed": TODAY})
        self.assertTrue(why and why[0].startswith("grant:"), why)

    def test_sign_verify_standing(self):
        obj = lib.sign("standing", self.BODY, SEED7)
        self.assertTrue(lib.verify("standing", obj, [APPROVER_PUB]))
        self.assertFalse(lib.verify("approval", obj, [APPROVER_PUB]), "the kind is signed too")

    def test_index_copies_standing(self):
        r = Registry(self)
        r.entry(ENTRY)
        good = r.signed("standing/someone.card.json", "standing", self.BODY)
        r.signed("standing/other.json", "standing", self.BODY)
        index, warnings = r.build()
        self.assertEqual(index["standing"], [good])
        self.assertTrue(any("standing/other.json refused" in w for w in warnings), warnings)

    def test_classify_standing_is_signed(self):
        c = pr_check.classify([{"filename": "standing/someone.card.json", "status": "added"}])
        self.assertEqual(len(c["signed"]), 1)
        obj = lib.sign("standing", self.BODY, SEED7)
        self.assertEqual(pr_check.signed_file_problems(
            "standing/someone.card.json", obj, [APPROVER_PUB], 0), [])
        self.assertTrue(pr_check.signed_file_problems(
            "standing/other.json", obj, [APPROVER_PUB], 0))

    def test_revoked_standing_entries_shape(self):
        base = {"seq": 1, "versions": [], "verifications": [], "ids": [], "passes": []}
        self.assertEqual(lib.shape_problems(
            "revoked", dict(base, standing=[{"id": "a.b", "sig": "c2ln", "reason": "r"}])), [])
        self.assertTrue(lib.shape_problems(
            "revoked", dict(base, standing=[{"id": "a.b", "reason": "r"}])), "names the object")


class StandingOwnerTests(unittest.TestCase):
    def test_standing_body_defaults_and_sorts(self):
        body = owner.standing_body("someone.card", ["world", "textures", "world"], TODAY)
        self.assertEqual(body, {"id": "someone.card", "grant": ["textures", "world"], "signed": TODAY})
        self.assertEqual(lib.shape_problems("standing", body), [])

    def test_standing_body_refuses_empty(self):
        with self.assertRaises(owner.Refused):
            owner.standing_body("someone.card", [], TODAY)
        with self.assertRaises(owner.Refused):
            owner.standing_body("someone.card", ["fight"], TODAY)

    def test_approve_args_standing_without_version(self):
        a = owner.approve_args(["someone.card", "--standing"])
        self.assertTrue(a.standing)
        self.assertIsNone(a.version)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            owner.approve_args(["someone.card"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            owner.approve_args(["someone.card", "1.0.0", "--standing"])

    def test_a_version_approval_brings_a_standing_one(self):
        files = owner.standing_with_approval("someone.card", ["combat"], None, {}, TODAY)
        self.assertEqual(files, {"standing/someone.card.json":
                                 ("standing", {"id": "someone.card", "grant": ["combat"], "signed": TODAY})})
        self.assertEqual(owner.standing_with_approval("someone.card", [], None, {}, TODAY), {},
                         "nothing deeper, nothing to stand")
        old = dict(lib.sign("standing", owner.standing_body("someone.card", ["combat", "world"], TODAY), SEED7))
        self.assertEqual(owner.standing_with_approval("someone.card", ["combat"], old, {}, TODAY), {},
                         "an old standing approval that covers it is kept")
        wider = owner.standing_with_approval("someone.card", ["combat", "position"], old, {"seq": 0}, TODAY)
        self.assertEqual(wider["standing/someone.card.json"][1]["grant"], ["combat", "position", "world"])
        self.assertIn("revoked.json", wider, "the old one is revoked when replaced")

    def test_approve_args_no_standing(self):
        self.assertTrue(owner.approve_args(["someone.card", "1.0.0", "--no-standing"]).no_standing)
        self.assertFalse(owner.approve_args(["someone.card", "1.0.0"]).no_standing)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            owner.approve_args(["someone.card", "--standing", "--no-standing"])

    def test_replacing_a_standing_approval_revokes_the_old_one(self):
        new = owner.standing_body("someone.card", ["textures"], TODAY)
        old = lib.sign("standing", dict(new, grant=["textures", "world"]), SEED7)
        files = owner.standing_files("someone.card", new, old, {"seq": 5})
        self.assertEqual(files["standing/someone.card.json"], ("standing", new))
        kind, rev = files["revoked.json"]
        self.assertEqual(kind, "revoked")
        self.assertEqual(rev["seq"], 6)
        self.assertEqual(rev["standing"], [{"id": "someone.card", "sig": old["sig"],
                                            "reason": "replaced by a newer standing approval"}])
        self.assertEqual(set(owner.standing_files("someone.card", new, None, {"seq": 5})),
                         {"standing/someone.card.json"}, "a first one revokes nothing")

    def test_revoke_standing_entry(self):
        body = owner.revoke_body({"seq": 3}, "standing", {"id": "someone.card", "sig": "c2ln"}, "taken over")
        self.assertEqual(body["standing"], [{"id": "someone.card", "sig": "c2ln", "reason": "taken over"}])
        self.assertEqual(body["seq"], 4)
        self.assertEqual(lib.shape_problems("revoked", body), [])


class AutoReleaseTests(unittest.TestCase):
    ENTRY = dict(ENTRY, maintainers=["helper"])

    @staticmethod
    def rel(tag, login="someone", asset="card.zip", draft=False, pre=False):
        return {"tag_name": tag, "draft": draft, "prerelease": pre, "author": {"login": login},
                "assets": [{"name": asset}]}

    def test_discover_picks_newer_published_owner_releases(self):
        found = pr_check.discover(self.ENTRY, [self.rel("v1.2.0", "helper"), self.rel("v1.1.0")])
        self.assertEqual(found, [{"version": "1.1.0", "tag": "v1.1.0", "asset": "card.zip"},
                                 {"version": "1.2.0", "tag": "v1.2.0", "asset": "card.zip"}])

    def test_discover_skips_prerelease_draft_and_strangers(self):
        rels = [self.rel("v1.1.0", pre=True), self.rel("v1.2.0", draft=True),
                self.rel("v1.3.0", "stranger"), self.rel("v1.4.0", asset="other.zip")]
        self.assertEqual(pr_check.discover(self.ENTRY, rels), [])

    def test_discover_skips_older_or_bad_tags(self):
        rels = [self.rel("v1.0.0"), self.rel("v0.9.0"), self.rel("latest"), self.rel("1.5.0")]
        self.assertEqual(pr_check.discover(self.ENTRY, rels), [])
        e = dict(self.ENTRY, versions=[{"version": "1.0.0-beta.2", "tag": "v1.0.0-beta.2",
                                        "asset": "card.zip"}])
        self.assertEqual([v["version"] for v in pr_check.discover(e, [self.rel("v1.0.0")])],
                         ["1.0.0"], "a release is newer than its pre-releases")

    def test_discover_off_when_auto_false(self):
        e = dict(self.ENTRY, auto=False)
        self.assertEqual(pr_check.discover(e, [self.rel("v1.1.0")]), [])

    def test_widened_reports_new_permission_and_host(self):
        last = {"permissions": ["fight"], "network": ["api.example.com"]}
        new = {"permissions": ["fight", "world"], "network": ["api.example.com", "dps.report"]}
        self.assertEqual(pr_check.widened(new, last), ["world", "network dps.report"])

    def test_widened_reports_new_gw2api_scope(self):
        last = {"permissions": ["gw2api"], "network": [], "gw2api": ["account"]}
        new = {"permissions": ["gw2api"], "network": [], "gw2api": ["account", "wallet"]}
        self.assertEqual(pr_check.widened(new, last), ["gw2api wallet"])
        self.assertEqual(pr_check.widened(last, new), [], "fewer scopes is within")

    def test_widened_empty_when_within(self):
        last = {"permissions": ["fight", "world"], "network": ["api.example.com"]}
        self.assertEqual(pr_check.widened({"permissions": ["fight"], "network": []}, last), [])

    def test_check_entry_accepts_auto_bool_refuses_other(self):
        self.assertEqual(lib.check_entry(dict(ENTRY, auto=False), "someone.card"), [])
        self.assertEqual(lib.check_entry(dict(ENTRY, auto="no"), "someone.card"),
                         ["auto: must be true or false"])

    def test_semver_order(self):
        order = ["0.9.0", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0", "1.0.1", "1.10.0"]
        self.assertEqual(sorted(reversed(order), key=lib.semver_key), order)


class AutoListTests(unittest.TestCase):
    """publish.auto_list with GitHub faked: releases, the package check and the contents API."""

    def setUp(self):
        import publish
        self.publish = publish
        self.r = Registry(self)
        self.r.entry(ENTRY)
        self.r.package("someone.card", "1.0.0", good_files())
        self.calls = []
        rels = [AutoReleaseTests.rel(t) for t in ("v1.1.0", "v1.2.0", "v1.3.0")]
        asks = {"1.1.0": ["fight"], "1.2.0": ["fight", "world"], "1.3.0": ["fight"]}

        def gh_json(path):
            if path.startswith("repos/someone/card/releases"):
                return rels
            if "/contents/" in path:
                return {"sha": "abc"}
            raise AssertionError(path)

        def check_version(env, entry, v):
            return {"id": entry["id"], "version": v["version"], "problems": [], "tree": "tree-" + v["version"],
                    "permissions": asks[v["version"]], "network": ["api.example.com"]}

        for mod, name, fn in ((publish, "gh_json", gh_json), (publish, "gh", lambda *a, **k: self.calls.append(a)),
                              (publish.pr_check, "check_version", check_version)):
            old = getattr(mod, name)
            setattr(mod, name, fn)
            self.addCleanup(setattr, mod, name, old)

    def test_lists_within_and_stops_at_a_widened_release(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            added = self.publish.auto_list({"REPO": "darkharasho/axidps-plugins"},
                                           json.loads(json.dumps(ENTRY)), self.r.packages)
        self.assertEqual([v["version"] for v, _ in added], ["1.1.0"])
        self.assertEqual([t for _, t in added], ["tree-1.1.0"], "the checked files' tree")
        self.assertIn("someone.card 1.2.0 asks for world; it needs a pull request", out.getvalue())
        self.assertEqual(self.calls, [], "nothing is written to the repository")

    def test_nothing_new_when_auto_false(self):
        e = dict(ENTRY, auto=False)
        self.assertEqual(self.publish.auto_list({"REPO": "x/y"}, e, self.r.packages), [])

    def test_auto_notes_round_trip(self):
        v = {"version": "1.1.0", "tag": "v1.1.0", "asset": "card.zip"}
        notes = self.publish.mirror_notes(ENTRY, v, "t" * 64, auto=True)
        rels = [{"tag_name": "someone.card@1.1.0", "body": notes},
                {"tag_name": "someone.card@1.0.0", "body": self.publish.mirror_notes(
                    ENTRY, ENTRY["versions"][0], "t" * 64, auto=False)},
                {"tag_name": "other.x@1.1.0", "body": notes},
                {"tag_name": "index", "body": "auto-listed: {}"}]
        self.assertEqual(self.publish.auto_marked(rels), {"someone.card": [v]},
                         "only a note whose version and id match its own tag counts")

    def test_with_auto_adds_recorded_versions_once(self):
        v = {"version": "1.1.0", "tag": "v1.1.0", "asset": "card.zip"}
        e = self.publish.with_auto(ENTRY, {"someone.card": [v, ENTRY["versions"][0]]})
        self.assertEqual([x["version"] for x in e["versions"]], ["1.0.0", "1.1.0"])
        self.assertEqual(len(ENTRY["versions"]), 1, "the entry itself is left alone")


class OwnerTests(unittest.TestCase):
    MANIFEST = {"id": "someone.card", "version": "1.0.0", "permissions": ["fight", "enemies"]}

    def test_approval_body(self):
        body = owner.approval_body("someone.card", "1.0.0", "a" * 64, self.MANIFEST,
                                   ["enemies"], False, TODAY)
        self.assertEqual(body, {"id": "someone.card", "version": "1.0.0", "tree": "a" * 64,
                                "verified": True, "grant": ["enemies"], "signed": TODAY})
        self.assertEqual(lib.shape_problems("approval", body), [])
        plain = owner.approval_body("someone.card", "1.0.0", "a" * 64, self.MANIFEST, [], True, TODAY)
        self.assertEqual((plain["verified"], plain["grant"]), (False, []))

    def test_grant_defaults_to_elevated(self):
        e = {"elevated": ["textures"]}
        self.assertEqual(owner.grant_for(e, [], False), ["textures"])
        self.assertEqual(owner.grant_for(e, ["textures"], False), ["textures"])
        with self.assertRaises(owner.Refused) as ctx:
            owner.grant_for(e, ["enemies"], False)
        self.assertIn("isn't in elevated", str(ctx.exception))
        self.assertEqual(owner.grant_for(e, [], True), [])

    def test_grant_with_no_verify_is_refused(self):
        with self.assertRaises(owner.Refused):
            owner.approval_body("someone.card", "1.0.0", "a" * 64, self.MANIFEST,
                                ["enemies"], True, TODAY)
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            owner.approve_args(["someone.card", "1.0.0", "--grant", "enemies", "--no-verify"])

    def test_grant_must_be_deeper_and_in_the_manifest(self):
        for grant in (["squad"], ["fight"], ["nope"]):
            with self.assertRaises(owner.Refused, msg=grant):
                owner.approval_body("someone.card", "1.0.0", "a" * 64, self.MANIFEST,
                                    grant, False, TODAY)

    def test_reserved_is_refused(self):
        saved, lib.RESERVED = lib.RESERVED, ("world",)
        self.addCleanup(setattr, lib, "RESERVED", saved)
        for p in lib.RESERVED:
            with self.assertRaises(owner.Refused, msg=p) as ctx:
                owner.approval_body("someone.card", "1.0.0", "a" * 64,
                                    dict(self.MANIFEST, permissions=["fight", p]), [p], False, TODAY)
            self.assertIn("no API", str(ctx.exception))
            with self.assertRaises(owner.Refused, msg=p):
                owner.pass_body("someone", B64_APPROVER, ["a.b.c"], [p], 90, TODAY)

    def test_pass_body(self):
        body = owner.pass_body("someone", B64_APPROVER, ["someone.*", "other.card"], ["enemies"],
                               90, TODAY)
        self.assertEqual(body, {"login": "someone", "ids": ["someone.*", "other.card"],
                                "grant": ["enemies"], "expires": "2027-02-24",
                                "key": B64_APPROVER})
        self.assertEqual(lib.shape_problems("pass", body), [])
        for args in [("bad login!", B64_APPROVER, ["a.b.c"], ["enemies"]),
                     ("someone", "AAAA", ["a.b.c"], ["enemies"]),
                     ("someone", B64_APPROVER, ["*"], ["enemies"]),
                     ("someone", B64_APPROVER, ["axidps.*"], ["enemies"]),
                     ("someone", B64_APPROVER, [], ["enemies"]),
                     ("someone", B64_APPROVER, ["a.b.c"], []),
                     ("someone", B64_APPROVER, ["a.b.c"], ["fight"])]:
            with self.assertRaises(owner.Refused, msg=args):
                owner.pass_body(*args, 90, TODAY)
        with self.assertRaises(owner.Refused):
            owner.pass_body("someone", B64_APPROVER, ["a.b.c"], ["enemies"], 0, TODAY)

    def test_revocations_match_trust_rs(self):
        r = {"seq": 3, "versions": [], "verifications": [], "ids": [], "passes": [],
             "approver": "x", "sig": "y"}
        out = owner.revoke_body(r, "verification", {"id": "a.b.c", "version": "1.0.0"}, "bad")
        self.assertEqual(out["seq"], 4)
        self.assertNotIn("sig", out)
        self.assertNotIn("approver", out)
        self.assertEqual(out["verifications"], [{"id": "a.b.c", "version": "1.0.0", "reason": "bad"}])
        out = owner.revoke_body(out, "version", {"id": "a.b.c", "version": "1.0.0",
                                                  "tree": "b" * 64}, "malware")
        self.assertEqual(out["versions"], [{"id": "a.b.c", "version": "1.0.0", "tree": "b" * 64,
                                            "reason": "malware"}])
        out = owner.revoke_body(out, "id", {"id": "a.b.c"}, "gone")
        out = owner.revoke_body(out, "pass", {"login": "x", "key": B64_APPROVER}, "lost")
        self.assertEqual(out["ids"], [{"id": "a.b.c", "reason": "gone"}])
        self.assertEqual(out["passes"], [{"login": "x", "key": B64_APPROVER, "reason": "lost"}])
        self.assertEqual(out["seq"], 7)
        self.assertEqual(lib.shape_problems("revoked", out), [])
        with self.assertRaises(owner.Refused):
            owner.revoke_body(out, "verification", {"id": "a.b.c", "version": "1.0.0"}, "")
        with self.assertRaises(owner.Refused):
            owner.revoke_body(out, "verification", {"id": "a.b.c", "version": "1.0.0"}, "é")

    def test_the_key_is_read_from_1password_only(self):
        self.assertEqual(owner.OP_REF, "op://Private/axidps approver key/private key")
        calls = []

        def fake_run(argv, **kw):
            calls.append((argv, kw))

            class R:
                returncode = 0
                stdout = SEED7
            return R()
        key = owner.read_key(run=fake_run)
        self.assertEqual(key, SEED7)
        [(argv, kw)] = calls
        self.assertEqual(argv, ["op", "read", owner.OP_REF])
        self.assertTrue(kw.get("capture_output"))


TESTER_KEY = base64.b64encode(bytes([9] * 32)).decode()


class TestersTests(unittest.TestCase):
    def setUp(self):
        self.r = Registry(self)
        self.files = good_files()
        v = lambda ver, **kw: dict({"version": ver, "tag": f"v{ver}", "asset": "card.zip"}, **kw)
        self.v = v
        self.r.entry(dict(ENTRY, versions=[v("1.0.0"), v("1.1.0-beta.1", preview=True)]))
        self.r.package("someone.card", "1.0.0", self.files)
        self.r.package("someone.card", "1.1.0-beta.1", good_files({"version": "1.1.0-beta.1"}))

    def test_entry_fields(self):
        e = dict(ENTRY, hidden=True, versions=[self.v("1.0.0", preview=True)])
        self.assertEqual(lib.check_entry(e, "someone.card"), [])
        self.assertTrue(lib.check_entry(dict(ENTRY, hidden="yes"), "someone.card"))
        self.assertTrue(lib.check_entry(dict(ENTRY, versions=[self.v("1.0.0", preview=1)]), "someone.card"))
        self.assertTrue(lib.check_entry(dict(ENTRY, versions=[self.v("1.0.0", beta=True)]), "someone.card"))

    def test_testers_shape(self):
        ok = {"testers": [{"login": "someone", "key": TESTER_KEY}]}
        self.assertEqual(lib.testers_problems(ok), [])
        for bad in ({}, {"testers": {}}, {"testers": [{"login": "someone"}]},
                    {"testers": [{"login": "bad login", "key": TESTER_KEY}]},
                    {"testers": [{"login": "someone", "key": "eA=="}]},
                    {"testers": ok["testers"] * 2},
                    {"testers": ok["testers"] + [{"login": "other", "key": TESTER_KEY}]},
                    {"testers": [], "extra": 1}):
            self.assertTrue(lib.testers_problems(bad), bad)

    def test_index_placement(self):
        index, _ = self.r.build()
        [listing] = index["plugins"]
        self.assertEqual([v["version"] for v in listing["versions"]], ["1.0.0"])
        self.assertEqual([v["version"] for v in listing["preview_versions"]], ["1.1.0-beta.1"])
        self.assertNotIn("preview", index)
        self.assertNotIn("testers", index, "no testers.json, no key: the old bytes stay")
        # Only previews: an empty `versions`, which old clients skip.
        self.r.entry(dict(ENTRY, versions=[self.v("1.1.0-beta.1", preview=True)]))
        [listing] = self.r.build()[0]["plugins"]
        self.assertEqual(listing["versions"], [])
        # Hidden: the whole listing in `preview`, every version together.
        self.r.entry(dict(ENTRY, hidden=True, versions=[self.v("1.0.0"), self.v("1.1.0-beta.1", preview=True)]))
        write(os.path.join(self.r.root, "testers.json"), {"testers": [{"login": "someone", "key": TESTER_KEY}]})
        index, _ = self.r.build()
        self.assertEqual(index["plugins"], [])
        [listing] = index["preview"]
        self.assertEqual([v["version"] for v in listing["versions"]], ["1.0.0", "1.1.0-beta.1"])
        self.assertNotIn("preview_versions", listing)
        self.assertEqual(index["testers"], [{"login": "someone", "key": TESTER_KEY}])
        # A bad testers.json is left out with a warning.
        write(os.path.join(self.r.root, "testers.json"), {"testers": [{"login": "someone"}]})
        index, warnings = self.r.build()
        self.assertNotIn("testers", index)
        self.assertTrue(any("testers.json refused" in w for w in warnings), warnings)

    def test_testers_edit(self):
        one = owner.testers_edit(None, "add", "someone", TESTER_KEY)
        self.assertEqual(one, {"testers": [{"login": "someone", "key": TESTER_KEY}]})
        other = base64.b64encode(bytes([8] * 32)).decode()
        rekeyed = owner.testers_edit(one, "add", "SomeOne", other)
        self.assertEqual(rekeyed, {"testers": [{"login": "SomeOne", "key": other}]})
        self.assertEqual(owner.testers_edit(one, "remove", "someone"), {"testers": []})
        for args in ((one, "remove", "nobody"), (one, "add", "other", TESTER_KEY), (one, "add", "x y", other)):
            with self.assertRaises(owner.Refused):
                owner.testers_edit(*args)

    def test_pr_rules(self):
        self.assertEqual([f["filename"] for f in pr_check.classify(
            [{"filename": "testers.json", "status": "modified"}])["testers"]], ["testers.json"])
        ok = {"testers": [{"login": "someone", "key": TESTER_KEY}]}
        self.assertEqual(pr_check.testers_change_problems("Owner", "owner", ok), [])
        self.assertTrue(pr_check.testers_change_problems("someone", "owner", ok))
        self.assertTrue(pr_check.testers_change_problems("owner", "owner", {"testers": [{}]}))
        # Dropping `preview` releases a version; it isn't a change to a listed version.
        old = dict(ENTRY, versions=[self.v("1.0.0", preview=True)])
        self.assertEqual(pr_check.new_versions(old, dict(ENTRY, versions=[self.v("1.0.0")])), ([], []))
        # A pre-release is only for a preview version or a hidden entry.
        pre = {"prerelease": True}
        self.assertTrue(pr_check.prerelease_problems(ENTRY, self.v("1.1.0-beta.1"), pre))
        self.assertEqual(pr_check.prerelease_problems(ENTRY, self.v("1.1.0-beta.1", preview=True), pre), [])
        self.assertEqual(pr_check.prerelease_problems(dict(ENTRY, hidden=True), self.v("0.1.0"), pre), [])
        self.assertEqual(pr_check.prerelease_problems(ENTRY, self.v("1.1.0"), {"prerelease": False}), [])


class PrDecisionTests(unittest.TestCase):
    def test_classify(self):
        c = pr_check.classify([
            {"filename": "plugins/a.b.c.json", "status": "added"},
            {"filename": "approvals/a.b.c/1.0.0.json", "status": "added"},
            {"filename": "passes/x.json", "status": "modified"},
            {"filename": "revoked.json", "status": "modified"},
            {"filename": "tools/registry/lib.py", "status": "modified"},
            {"filename": "plugins/sub/x.json", "status": "added"},
        ])
        self.assertEqual([f["filename"] for f in c["plugins"]], ["plugins/a.b.c.json"])
        self.assertEqual([f["filename"] for f in c["signed"]],
                         ["approvals/a.b.c/1.0.0.json", "passes/x.json", "revoked.json"])
        self.assertEqual([f["filename"] for f in c["other"]],
                         ["tools/registry/lib.py", "plugins/sub/x.json"])

    def test_file_list_must_be_complete_and_small(self):
        self.assertEqual(pr_check.file_count_problems(3, 3), [])
        self.assertEqual(pr_check.file_count_problems(100, 100), [])
        # GitHub's file list stops at 3000: a short list must never pass as complete.
        self.assertTrue(pr_check.file_count_problems(3000, 3001))
        self.assertTrue(pr_check.file_count_problems(99, 100))
        self.assertTrue(pr_check.file_count_problems(101, 101))

    def test_ownership(self):
        old = dict(ENTRY, maintainers=["helper"])
        self.assertEqual(pr_check.ownership_problems(None, ENTRY, "someone"), [])
        self.assertTrue(pr_check.ownership_problems(None, ENTRY, "stranger"))
        self.assertEqual(pr_check.ownership_problems(old, old, "someone"), [])
        self.assertEqual(pr_check.ownership_problems(old, old, "helper"), [])
        self.assertTrue(pr_check.ownership_problems(old, old, "stranger"))
        # A maintainer can't hand the id to someone else; GitHub logins compare without case.
        self.assertTrue(pr_check.ownership_problems(old, dict(old, owner="helper"), "helper"))
        self.assertEqual(pr_check.ownership_problems(old, dict(old, owner="helper"), "SomeOne"), [])

    def test_listed_versions_dont_change(self):
        v1 = ENTRY["versions"][0]
        v2 = {"version": "1.1.0", "tag": "v1.1.0", "asset": "card.zip"}
        new, problems = pr_check.new_versions(ENTRY, dict(ENTRY, versions=[v1, v2]))
        self.assertEqual((new, problems), ([v2], []))
        self.assertEqual(pr_check.new_versions(None, ENTRY), ([v1], []))
        _, problems = pr_check.new_versions(ENTRY, dict(ENTRY, versions=[dict(v1, tag="v1.0.0b")]))
        self.assertTrue(problems)
        _, problems = pr_check.new_versions(dict(ENTRY, versions=[v1, v2]), ENTRY)
        self.assertTrue(problems)

    def test_release_author(self):
        e = dict(ENTRY, maintainers=["helper"])
        self.assertTrue(pr_check.release_author_ok(e, {"author": {"login": "Helper"}}))
        self.assertFalse(pr_check.release_author_ok(e, {"author": {"login": "stranger"}}))
        self.assertFalse(pr_check.release_author_ok(e, {}))

    def test_auto_merge(self):
        ok = dict(plugins_only=True, problems=[], deeper=[], verify=False, setting="on")
        self.assertTrue(pr_check.auto_merge(**ok))
        self.assertTrue(pr_check.auto_merge(**dict(ok, setting="")))
        for edit in ({"plugins_only": False}, {"problems": ["x"]}, {"deeper": ["world"]},
                     {"verify": True}, {"setting": "off"}, {"setting": "OFF"}):
            self.assertFalse(pr_check.auto_merge(**dict(ok, **edit)), edit)

    def test_signed_file_checks(self):
        tree = "c" * 64
        a = lib.sign("approval", {"id": "a.b.c", "version": "1.0.0", "tree": tree,
                                  "verified": True, "grant": [], "signed": TODAY}, SEED7)
        keys = [APPROVER_PUB]
        self.assertEqual(pr_check.signed_file_problems("approvals/a.b.c/1.0.0.json", a, keys, 0), [])
        self.assertTrue(pr_check.signed_file_problems("approvals/a.b.c/2.0.0.json", a, keys, 0))
        self.assertTrue(pr_check.signed_file_problems("approvals/a.b.c/1.0.0.json",
                                                      dict(a, tree="d" * 64), keys, 0))
        self.assertTrue(pr_check.signed_file_problems("approvals/a.b.c/1.0.0.json", a, [], 0))
        p = lib.sign("pass", {"login": "x", "ids": ["x.*"], "grant": ["world"],
                              "expires": "2027-01-01", "key": B64_APPROVER}, SEED7)
        self.assertEqual(pr_check.signed_file_problems("passes/x.json", p, keys, 0), [])
        self.assertTrue(pr_check.signed_file_problems("passes/y.json", p, keys, 0))
        r = lib.sign("revoked", {"seq": 2, "versions": [], "verifications": [], "ids": [],
                                 "passes": []}, SEED7)
        self.assertEqual(pr_check.signed_file_problems("revoked.json", r, keys, 1), [])
        self.assertTrue(pr_check.signed_file_problems("revoked.json", r, keys, 2))

    def test_elevated_matches_manifest(self):
        self.assertEqual(
            pr_check.elevated_problems({"elevated": ["textures"]}, ["textures", "world"]),
            ["the manifest asks for textures, world; elevated lists textures"])
        self.assertEqual(
            pr_check.elevated_problems({"elevated": ["world", "textures"]}, ["textures", "world"]), [])
        self.assertEqual(pr_check.elevated_problems({"elevated": []}, []), [])

    def test_comment_shows_elevated(self):
        base = {"id": "a.b.c", "version": "1.0.0", "permissions": ["fight", "textures"],
                "network": []}
        self.assertIn("- elevated: `textures`",
                      pr_check.comment([dict(base, elevated=["textures"])], []))
        self.assertIn("- elevated: none", pr_check.comment([dict(base, elevated=[])], []))

    def test_comment_keeps_untrusted_text_in_code(self):
        body = pr_check.comment([{
            "id": "a.b.c", "version": "1.0.0", "tree": "c" * 64, "sha256": "d" * 64,
            "permissions": ["fight", "world"], "network": ["api.example.com"],
            "deeper": ["world"], "approved": False, "problems": ["entry \"@someone `x`\": bad"],
        }], ["owner: @x"])
        self.assertIn(pr_check.MARKER, body)
        self.assertIn("needs approval to load", body)
        self.assertNotIn("`x`", body)
        for line in body.splitlines():
            if "@" in line:
                self.assertTrue(line.strip().startswith("- `") or line.strip().startswith("`"), line)



class PortFixtures(unittest.TestCase):
    """port-fixtures.json pins AxiAdmin's TypeScript port; it must match what lib produces."""

    def test_port_fixtures_are_current(self):
        import port_fixtures
        with open(port_fixtures.PATH, encoding="utf-8") as f:
            committed = json.load(f)
        built = port_fixtures.build()
        self.assertEqual(built["comments"], committed["comments"])
        self.assertEqual(built["approval_files"], committed["approval_files"])
        # Deflate output can differ between zlib versions, so zip bytes aren't compared; what
        # the port sees (the unpacked result) is, and the committed bytes must still decode to it.
        self.assertEqual([{k: v for k, v in z.items() if k != "zip"} for z in built["zips"]],
                         [{k: v for k, v in z.items() if k != "zip"} for z in committed["zips"]])
        for z in committed["zips"]:
            try:
                files = lib._unpack(base64.b64decode(z["zip"]))
            except ValueError:
                self.assertTrue(z["refused"], z["name"])
                continue
            self.assertFalse(z["refused"], z["name"])
            self.assertEqual({p: base64.b64encode(b).decode() for p, b in files.items()},
                             z["files"], z["name"])
            self.assertEqual(lib.tree_hash(list(files.items())), z["tree"], z["name"])

    def test_approval_files_verify_and_are_canonical_text(self):
        import port_fixtures
        with open(port_fixtures.PATH, encoding="utf-8") as f:
            committed = json.load(f)  # key order survives the trip from disk
        self.assertTrue(committed["approval_files"])
        for a in committed["approval_files"]:
            self.assertEqual(list(a["obj"]), ["id", "version", "tree", "verified", "grant",
                                              "signed", "approver", "sig"])
            self.assertEqual(json.dumps(a["obj"], indent=2, ensure_ascii=True) + "\n", a["text"])
            self.assertEqual(json.loads(a["text"]), a["obj"])
            self.assertTrue(lib.verify("approval", a["obj"], [base64.b64decode(a["pub"])]))


class PopularityTests(unittest.TestCase):
    ID = "someone.card"

    def setUp(self):
        self.r = Registry(self)
        v = lambda ver, **kw: dict({"version": ver, "tag": f"v{ver}", "asset": "card.zip"}, **kw)
        self.v = v
        self.r.entry(dict(ENTRY, versions=[v("1.0.0"), v("1.1.0"), v("1.2.0"),
                                           v("1.3.0", preview=True)]))
        for ver in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            self.r.package(self.ID, ver, good_files({"version": ver}))
        self.counts = {self.tag("1.0.0"): 500, self.tag("1.1.0"): 40, self.tag("1.2.0"): 30,
                       self.tag("1.3.0"): 900}
        self.baseline({self.tag("1.1.0"): 10})

    def tag(self, ver, pid=ID):
        return lib.mirror_tag(pid, ver)

    def baseline(self, counts):
        write(os.path.join(self.r.root, "popularity-baseline.json"),
              {"recorded": "2026-12-06T00:00:00Z", "counts": counts})

    def pop(self, index, pid=ID):
        [listing] = [l for l in index["plugins"] + index.get("preview", []) if l["id"] == pid]
        return listing["popularity"]

    def test_popularity_newest_two_public_versions(self):
        index, _ = self.r.build(counts=self.counts)
        self.assertEqual(self.pop(index), 30)  # max(40 - 10, 30); 1.3.0 is a preview, 1.0.0 too old

    def test_popularity_never_negative_and_missing_is_zero(self):
        self.baseline({self.tag("1.1.0"): 100, self.tag("1.2.0"): 100})
        self.assertEqual(self.pop(self.r.build(counts=self.counts)[0]), 0)
        self.baseline({})
        self.assertEqual(self.pop(self.r.build(counts={self.tag("1.3.0"): 900})[0]), 0)

    def test_no_baseline_means_zero(self):
        os.remove(os.path.join(self.r.root, "popularity-baseline.json"))
        index, warnings = self.r.build(counts=self.counts)
        self.assertEqual(self.pop(index), 0)
        self.assertNotIn("popularity_at", index)
        self.assertFalse(any("popularity" in w for w in warnings), warnings)
        write(os.path.join(self.r.root, "popularity-baseline.json"), b"{nope")
        index, warnings = self.r.build(counts=self.counts)
        self.assertEqual(self.pop(index), 0)
        self.assertNotIn("popularity_at", index)
        self.assertEqual(sum("popularity-baseline.json" in w for w in warnings), 1, warnings)

    def test_refresh_sets_popularity_at(self):
        index, _ = self.r.build("2026-12-06T00:00:00Z", counts=self.counts, previous=None)
        self.assertEqual(index["popularity_at"], "2026-12-06T00:00:00Z")

    def moved(self):
        return dict(self.counts, **{self.tag("1.2.0"): 300})

    def test_carry_over_inside_a_day(self):
        prev, _ = self.r.build("2026-12-06T00:00:00Z", counts=self.counts)
        self.assertEqual(self.pop(prev), 30)
        new, _ = self.r.build("2026-12-06T20:00:00Z", counts=self.moved(), previous=prev)
        self.assertEqual(self.pop(new), 30)
        self.assertEqual(new["popularity_at"], "2026-12-06T00:00:00Z")
        old = build_index.render(prev)
        self.assertEqual(build_index.render(build_index.keep_time(new, old)), old)

    def test_refresh_after_a_day(self):
        prev, _ = self.r.build("2026-12-06T00:00:00Z", counts=self.counts)
        new, _ = self.r.build("2026-12-07T00:00:00Z", counts=self.moved(), previous=prev)
        self.assertEqual(self.pop(new), 300)
        self.assertEqual(new["popularity_at"], "2026-12-07T00:00:00Z")

    def add_other(self):
        self.r.entry(dict(ENTRY, id="other.card", repo="other/card", owner="other"))
        self.r.package("other.card", "1.0.0", good_files({"id": "other.card"}))

    def test_bad_carried_value_counts_as_not_carried(self):
        prev, _ = self.r.build("2026-12-06T00:00:00Z", counts=self.counts)
        for bad in (True, -5, 2.5, "30"):
            prev["plugins"][0]["popularity"] = bad
            new, _ = self.r.build("2026-12-06T20:00:00Z", counts=self.moved(), previous=prev)
            self.assertEqual(self.pop(new), 300, bad)  # the live count, as for a new plugin

    def test_negative_baseline_is_refused(self):
        self.baseline({self.tag("1.2.0"): -100})
        index, warnings = self.r.build(counts=self.counts)
        self.assertEqual(self.pop(index), 0)
        self.assertTrue(any("popularity-baseline.json refused" in w for w in warnings), warnings)

    def test_refresh_when_previous_time_is_in_the_future(self):
        prev, _ = self.r.build("2026-12-08T00:00:00Z", counts=self.counts)
        new, _ = self.r.build("2026-12-06T20:00:00Z", counts=self.moved(), previous=prev)
        self.assertEqual(self.pop(new), 300)
        self.assertEqual(new["popularity_at"], "2026-12-06T20:00:00Z")

    def test_new_plugin_gets_live_count_inside_a_day(self):
        prev, _ = self.r.build("2026-12-06T00:00:00Z", counts=self.counts)
        self.add_other()
        counts = dict(self.moved(), **{self.tag("1.0.0", "other.card"): 7})
        new, _ = self.r.build("2026-12-06T20:00:00Z", counts=counts, previous=prev)
        self.assertEqual((self.pop(new), self.pop(new, "other.card")), (30, 7))
        self.assertEqual(new["popularity_at"], "2026-12-06T00:00:00Z")

    def test_counts_missing_carries_over(self):
        prev, _ = self.r.build("2026-12-06T00:00:00Z", counts=self.counts)
        self.add_other()
        new, _ = self.r.build("2026-12-09T00:00:00Z", counts=None, previous=prev)
        self.assertEqual((self.pop(new), self.pop(new, "other.card")), (30, 0))
        self.assertEqual(new["popularity_at"], "2026-12-06T00:00:00Z")

    def test_hidden_listing_has_fields(self):
        self.r.entry(dict(ENTRY, hidden=True, versions=[self.v("1.0.0"), self.v("1.1.0"),
                                                         self.v("1.2.0"), self.v("1.3.0", preview=True)]))
        index, _ = self.r.build(counts=self.counts, listed={self.ID: "2026-12-01T10:00:00Z"})
        self.assertEqual(index["plugins"], [])
        [listing] = index["preview"]
        self.assertEqual((listing["popularity"], listing["listed"]), (30, "2026-12-01T10:00:00Z"))

    def test_listed_from_injected_and_absent(self):
        self.add_other()
        index, _ = self.r.build(listed={self.ID: "2026-12-01T10:00:00Z"})
        by_id = {l["id"]: l for l in index["plugins"]}
        self.assertEqual(by_id[self.ID]["listed"], "2026-12-01T10:00:00Z")
        self.assertNotIn("listed", by_id["other.card"])

    def test_git_listed(self):
        import subprocess
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)

        def git(*args, date):
            env = dict(os.environ, GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date,
                       GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com",
                       GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com",
                       GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
            subprocess.run(["git", "-C", d, *args], check=True, env=env, capture_output=True)

        git("init", "-q", date="2026-12-01T10:00:00+02:00")
        write(os.path.join(d, "plugins/a.json"), {"v": 1})
        git("add", ".", date="2026-12-01T10:00:00+02:00")
        git("commit", "-qm", "a", date="2026-12-01T10:00:00+02:00")
        write(os.path.join(d, "plugins/a.json"), {"v": 2})
        write(os.path.join(d, "plugins/b.json"), {"v": 1})
        git("add", ".", date="2026-12-03T09:30:00-05:00")
        git("commit", "-qm", "b", date="2026-12-03T09:30:00-05:00")
        self.assertEqual(build_index.git_listed(d),
                         {"a": "2026-12-01T08:00:00Z", "b": "2026-12-03T14:30:00Z"})
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(build_index.git_listed(self.r.packages), {})
        self.assertEqual(err.getvalue().count("::warning::"), 1, err.getvalue())

    def test_counts_of(self):
        import publish
        rels = [
            {"tag_name": "someone.card@1.0.0", "body": "",
             "assets": [{"name": "someone.card-1.0.0.zip", "download_count": 12}]},
            {"tag_name": "example.hello@2.0.0", "body": "",
             "assets": [{"name": "other.zip", "download_count": 99},
                        {"name": "example.hello-2.0.0.zip", "download_count": 3}]},
            {"tag_name": "index", "body": "",
             "assets": [{"name": "index.json", "download_count": 1000}]},
            {"tag_name": "someone.card@1.1.0", "body": "",
             "assets": [{"name": "card.zip", "download_count": 5}, "junk"]},
            {"tag_name": "bad@1.0.0", "assets": "nope"},
            "not a release",
        ]
        self.assertEqual(publish.counts_of(rels),
                         {"someone.card@1.0.0": 12, "example.hello@2.0.0": 3})


class MirrorCacheTests(unittest.TestCase):
    TAG = "darkharasho.card@1.0.0"

    def setUp(self):
        import publish
        self.publish = publish
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.data = b"zip bytes"
        with open(os.path.join(self.dir, self.TAG + ".zip"), "wb") as f:
            f.write(self.data)
        self.calls = []
        for name in ("gh", "gh_json"):
            old = getattr(publish, name)
            setattr(publish, name, lambda *a, _n=name, **k: self.calls.append((_n, a)) or {"assets": [{"name": "n.zip"}]})
            self.addCleanup(setattr, publish, name, old)

    def run_mirrored(self, known, tags=None):
        tags = {self.TAG} if tags is None else tags
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            ok = self.publish.mirrored("x/y", self.TAG, "n.zip", self.dir, known, tags)
        return ok, out.getvalue()

    def test_cached_zip_is_used_without_network(self):
        ok, _ = self.run_mirrored({self.TAG: lib.sha256_hex(self.data)})
        self.assertTrue(ok)
        self.assertEqual(self.calls, [])

    def test_cached_zip_not_in_previous_index_is_used(self):
        ok, _ = self.run_mirrored({})
        self.assertTrue(ok)
        self.assertEqual(self.calls, [])

    def test_cached_zip_with_wrong_hash_is_downloaded_again(self):
        orig = self.publish.gh
        def fake_gh(*a, **k):
            self.calls.append(("gh", a))
            d = a[a.index("-D") + 1]
            with open(os.path.join(d, "n.zip"), "wb") as f:
                f.write(b"fresh")
        self.publish.gh = fake_gh
        self.addCleanup(setattr, self.publish, "gh", orig)
        ok, out = self.run_mirrored({self.TAG: "0" * 64})
        self.assertTrue(ok)
        downloads = [c for c in self.calls if c[0] == "gh" and c[1][:2] == ("release", "download")]
        self.assertEqual(len(downloads), 1)
        self.assertIn("::warning::", out)
        self.assertIn(self.TAG, out)

    def test_cached_zip_without_a_release_is_mirrored_again(self):
        def gone(*a, **k):
            self.calls.append(("gh_json", a))
            raise self.publish.Missing("no release")
        orig = self.publish.gh_json
        self.publish.gh_json = gone
        self.addCleanup(setattr, self.publish, "gh_json", orig)
        ok, _ = self.run_mirrored({self.TAG: lib.sha256_hex(self.data)}, tags=set())
        self.assertFalse(ok)  # main() calls mirror() on False
        self.assertEqual([c[0] for c in self.calls], ["gh_json"])

    def test_previous_hashes(self):
        def item(v, s):
            return {"version": v, "sha256": s}
        index = {
            "plugins": [{"id": "a.b", "versions": [item("1.0.0", "s1"), item("1.1.0", "s2")]}],
            "preview": [{"id": "c.d", "versions": [item("0.1.0", "s3")]}],
        }
        index["plugins"][0]["preview_versions"] = [item("2.0.0-rc.1", "s4")]
        self.assertEqual(self.publish.previous_hashes(index), {
            lib.mirror_tag("a.b", "1.0.0"): "s1", lib.mirror_tag("a.b", "1.1.0"): "s2",
            lib.mirror_tag("a.b", "2.0.0-rc.1"): "s4", lib.mirror_tag("c.d", "0.1.0"): "s3"})


if __name__ == "__main__":
    unittest.main()


class WriteEntryTests(unittest.TestCase):
    def test_write_entry_refuses_outside_ci(self):
        import publish
        old = os.environ.pop("GITHUB_ACTIONS", None)
        self.addCleanup(lambda: old is None or os.environ.__setitem__("GITHUB_ACTIONS", old))
        with self.assertRaises(RuntimeError):
            publish.write_entry(dict(ENTRY))
        self.assertFalse(os.path.exists(os.path.join(os.getcwd(), "plugins", "someone.card.json")))


class MirrorTreeTests(unittest.TestCase):
    def test_mirror_refuses_files_other_than_the_checked_ones(self):
        import publish
        r = Registry(self)
        made = []
        zpath = os.path.join(r.packages, "src.zip")
        write(zpath, zip_of(good_files({"version": "1.0.0"})))
        patches = ((publish.pr_check, "author_release", lambda e, v: ({}, {"name": "card.zip"})),
                   (publish.pr_check, "download_asset", lambda repo, a, d: __import__("shutil").copy(zpath, d) and os.path.join(d, "src.zip")),
                   (publish, "gh", lambda *a, **k: made.append(a)))
        for mod, name, fn in patches:
            old = getattr(mod, name)
            setattr(mod, name, fn)
            self.addCleanup(setattr, mod, name, old)
        v = ENTRY["versions"][0]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            ok = publish.mirror("x/y", ENTRY, v, r.packages, "sha", auto=True, tree="f" * 64)
        self.assertFalse(ok)
        self.assertEqual(made, [], "nothing mirrored")
        self.assertIn("aren't the files that were checked", out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()):
            ok = publish.mirror("x/y", ENTRY, v, r.packages, "sha", auto=True,
                                tree=lib.tree_hash(good_files({"version": "1.0.0"})))
        self.assertTrue(ok)
