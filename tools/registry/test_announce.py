import unittest

import announce


def listing(pid, *versions, **kw):
    return dict({"id": pid, "name": pid.split(".")[-1].title(), "author": "jo",
                 "repo": f"jo/{pid}", "description": "Does a thing.",
                 "versions": [{"version": v} for v in versions]}, **kw)


def index(*listings, preview=()):
    return {"plugins": list(listings), "preview": list(preview)}


class Announcements(unittest.TestCase):
    def test_new_plugin_and_update(self):
        old = index(listing("jo.a", "1.0.0"))
        new = index(listing("jo.a", "1.0.0", "1.1.0"), listing("jo.b", "0.1.0"))
        got = [(k, l["id"], v) for k, l, v in announce.announcements(old, new)]
        self.assertEqual(got, [("update", "jo.a", "1.1.0"), ("new", "jo.b", "0.1.0")])

    def test_nothing_changed_or_only_popularity(self):
        old = index(listing("jo.a", "1.0.0"))
        new = index(listing("jo.a", "1.0.0", popularity=5))
        self.assertEqual(announce.announcements(old, new), [])

    def test_no_previous_index_announces_nothing(self):
        self.assertEqual(announce.announcements(None, index(listing("jo.a", "1.0.0"))), [])

    def test_hidden_and_preview_versions_stay_quiet(self):
        old = index(listing("jo.a", "1.0.0"))
        new = index(listing("jo.a", "1.0.0", preview_versions=[{"version": "2.0.0"}]),
                    preview=[listing("jo.h", "0.1.0")])
        self.assertEqual(announce.announcements(old, new), [])

    def test_hidden_going_public_is_new(self):
        old = index(preview=[listing("jo.h", "0.1.0")])
        new = index(listing("jo.h", "0.1.0"))
        self.assertEqual([k for k, _, _ in announce.announcements(old, new)], ["new"])

    def test_semver_not_string_order(self):
        old = index(listing("jo.a", "0.9.0"))
        new = index(listing("jo.a", "0.9.0", "0.10.0"))
        self.assertEqual(announce.announcements(old, new)[0][2], "0.10.0")


class Payloads(unittest.TestCase):
    def test_new_has_description_image_and_no_mentions(self):
        l = listing("jo.a", "1.0.0", thumbnail={"url": "https://x/t.png"})
        [p] = announce.payloads([("new", l, "1.0.0")])
        e = p["embeds"][0]
        self.assertEqual(e["title"], "New plugin: A 1.0.0")
        self.assertIn("Does a thing.", e["description"])
        self.assertEqual(e["image"]["url"], "https://x/t.png")
        self.assertEqual(e["url"], "https://github.com/jo/jo.a")
        self.assertEqual(p["allowed_mentions"], {"parse": []})

    def test_update_uses_release_notes_trimmed(self):
        l = listing("jo.a", "1.1.0")
        [p] = announce.payloads([("update", l, "1.1.0")], lambda pid, v: "x" * 5000)
        d = p["embeds"][0]["description"]
        self.assertLess(len(d), 1600)
        self.assertEqual(p["embeds"][0]["title"], "A 1.1.0")

    def test_update_notes_failure_falls_back(self):
        def boom(pid, v):
            raise RuntimeError("no release")
        [p] = announce.payloads([("update", listing("jo.a", "1.1.0"), "1.1.0")], boom)
        self.assertEqual(p["embeds"][0]["description"], "A new version is in the store.")

    def test_big_burst_is_one_line(self):
        items = [("new", listing(f"jo.p{i}", "1.0.0"), "1.0.0") for i in range(11)]
        [p] = announce.payloads(items)
        self.assertTrue(p["content"].startswith("New in the plugin store: "))


class Run(unittest.TestCase):
    def test_posts_each_and_survives_failures(self):
        old = index(listing("jo.a", "1.0.0"))
        new = index(listing("jo.a", "1.0.0", "1.1.0"), listing("jo.b", "0.1.0"))
        sent, warned = [], []

        def post(url, body):
            if len(sent) == 0:
                sent.append(body)
                raise OSError("down")
            sent.append(body)
        n = announce.run("https://hook", old, new, lambda *a: "notes", post=post, warn=warned.append)
        self.assertEqual((n, len(sent), len(warned)), (1, 2, 1))
        self.assertNotIn("hook", warned[0])

    def test_no_webhook_posts_nothing(self):
        self.assertEqual(announce.run("", None, index(), lambda *a: None, post=None), 0)


if __name__ == "__main__":
    unittest.main()
