"""Posts new plugins and new versions to the Axi apps' Discord releases channel. publish.py calls
`run` after it uploads a changed index, with the previous and the new index.

Only public listings count: hidden plugins (the index's `preview`) and preview versions (a
listing's `preview_versions`) stay quiet until they go public. A plugin that wasn't public before
is "new"; one whose newest public version went up is an update. Nothing is posted when there is no
previous index, so a first publish doesn't post every plugin. Posting never stops a publish."""

import json
import urllib.request

import lib

MAX_POSTS = 10  # per run; a bigger burst (a bulk listing) gets one summary line instead
NOTES_MAX = 1500
COLOR = 0x4C8BF5
FOOTER = "AxiDPS plugin store"


def _public(index):
    out = {}
    for listing in (index or {}).get("plugins") or []:
        versions = [v["version"] for v in listing.get("versions") or [] if isinstance(v, dict)
                    and isinstance(v.get("version"), str)]
        if isinstance(listing, dict) and isinstance(listing.get("id"), str) and versions:
            out[listing["id"]] = (listing, max(versions, key=lib.semver_key))
    return out


def announcements(old, new):
    """`[(kind, listing, version)]`, kind "new" or "update", in the new index's order."""
    if not old:
        return []
    before, after = _public(old), _public(new)
    out = []
    for pid, (listing, newest) in after.items():
        if pid not in before:
            out.append(("new", listing, newest))
        elif lib.semver_key(newest) > lib.semver_key(before[pid][1]):
            out.append(("update", listing, newest))
    return out


def _trim(text, limit):
    text = (text or "").strip()
    return text if len(text) <= limit else text[:limit].rstrip() + "\n..."


def embed(kind, listing, version, notes=None):
    name = listing.get("name") or listing["id"]
    author = listing.get("author")
    repo = listing.get("repo")
    if kind == "new":
        title = f"New plugin: {name} {version}"
        desc = _trim(listing.get("description"), NOTES_MAX)
        desc += "\n\nGet it in AxiDPS: open the hub, then Marketplace."
    else:
        title = f"{name} {version}"
        desc = _trim(notes, NOTES_MAX) or "A new version is in the store."
    e = {"title": title, "description": desc.strip(), "color": COLOR,
         "footer": {"text": FOOTER + (f" · by {author}" if author else "")}}
    if repo:
        e["url"] = f"https://github.com/{repo}"
    thumb = (listing.get("thumbnail") or {}).get("url")
    if thumb:
        e["image" if kind == "new" else "thumbnail"] = {"url": thumb}
    return e


def payloads(items, notes_for=lambda pid, version: None):
    """The webhook bodies for `items` (from `announcements`), one post each."""
    if len(items) > MAX_POSTS:
        names = ", ".join(f"{(l.get('name') or l['id'])} {v}" for _, l, v in items)
        return [{"content": _trim("New in the plugin store: " + names, 1900),
                 "allowed_mentions": {"parse": []}}]
    out = []
    for kind, listing, version in items:
        notes = None
        if kind == "update":
            try:
                notes = notes_for(listing["id"], version)
            except Exception:  # noqa: BLE001 - notes are optional
                notes = None
        # Notes come from plugin authors: never let them ping anyone.
        out.append({"embeds": [embed(kind, listing, version, notes)],
                    "allowed_mentions": {"parse": []}})
    return out


def _post(url, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "axidps-plugins-publish"})
    with urllib.request.urlopen(req, timeout=20) as r:
        r.read()


def run(webhook, old, new, notes_for, post=_post, warn=print):
    """Posts each announcement; returns how many went out. Failures only warn."""
    if not webhook:
        return 0
    sent = 0
    for body in payloads(announcements(old, new), notes_for):
        try:
            post(webhook, body)
            sent += 1
        except Exception as e:  # noqa: BLE001 - never stops a publish
            warn(f"Discord post failed: {type(e).__name__}")
    return sent
