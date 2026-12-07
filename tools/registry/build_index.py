#!/usr/bin/env python3
"""Builds the store index from a registry checkout and its mirrored package zips, and signs it
with the index key from the INDEX_KEY environment variable (a PKCS#8 PEM; CI only).

    INDEX_KEY=... python3 -I tools/registry/build_index.py --root . --packages <dir> \\
        --out <dir> [--previous <old index.json>] [--generated 2026-11-26T12:00:00Z]

<dir> holds one `<id>@<version>.zip` per mirrored version. Writes <out>/index.json and
<out>/index.json.sig. With --previous, an index that differs only in `generated` keeps the old
time, so its bytes (and signature) don't change. Approvals, passes and revoked.json are copied
only if they verify against keys/approvers.txt (standing approvals too); the client checks them again itself.

Each listing's thumbnail, screenshots and README.md (with the images it shows) are fetched from
raw.githubusercontent.com at the newest version's tag and listed by URL, SHA-256 and size. A
network failure stops the build, so a flaky fetch never publishes an index without them.

For the store's testers, and out of sight of axidps 1.1.1 and older (which read only `plugins`
and each listing's `versions`): hidden entries go in a top-level `preview` list, preview
versions in their listing's `preview_versions`, and testers.json's list in `testers`.

Each listing has `popularity`: for the newest public version and the one before it, the downloads
of its mirrored zip (--counts, `{tag: count}`) less popularity-baseline.json's count for it,
never below 0, and the larger of the two. Counts are taken at most once a day (`popularity_at`);
other runs carry the previous index's values. Without a usable baseline every value is 0. Each
listing also has `listed`, the time the commit that first added plugins/<id>.json was made."""

import argparse
import datetime
import glob
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lib  # noqa: E402


# The client reads at most this many cursor thumbnails (index.rs MAX_CURSOR_MEDIA).
MAX_CURSOR_MEDIA = 6


def semver_key(v):
    m = lib._SEMVER.fullmatch(v)
    pre = m.group(4)
    ids = tuple((0, int(x), "") if x.isdigit() else (1, 0, x) for x in pre.split(".")) if pre else ()
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0 if pre else 1, ids)


def _load(path):
    with open(path, "rb") as f:
        return json.load(f)


class FetchError(Exception):
    """A fetch that failed for a reason other than the file not being there."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def http_fetch(url, limit):
    """GET a raw.githubusercontent.com `url`: at most `limit + 1` bytes, or None if it isn't
    there (404, or a redirect, which the client won't follow either)."""
    if not url.startswith(lib.RAW_PREFIX):
        raise FetchError(f"{url}: not on raw.githubusercontent.com")
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": "axidps-plugins-registry"})
    try:
        with opener.open(req, timeout=60) as r:
            return r.read(limit + 1)
    except urllib.error.HTTPError as e:
        if e.code == 404 or 300 <= e.code < 400:
            return None
        raise FetchError(f"{url}: HTTP {e.code}") from None
    except (urllib.error.URLError, OSError) as e:
        raise FetchError(f"{url}: {e}") from None


_FENCE = re.compile(r" {0,3}(`{3,}|~{3,})")
_IMAGE = re.compile(r"""!\[[^\]\n]*\]\(\s*(<[^<>\n]*>|[^\s()<>]+)(?:\s+(?:"[^"\n]*"|'[^'\n]*'))?\s*\)""")


def readme_images(text):
    """The `src` of each Markdown image (`![alt](src)`, `![alt](src "title")`, `![alt](<src>)`)
    outside fenced code, trimmed and without angle brackets, once each, in order."""
    out, fence = [], None
    for line in text.splitlines():
        m = _FENCE.match(line)
        if m:
            mark = m.group(1)
            if fence is None:
                fence = mark
            elif mark[0] == fence[0] and len(mark) >= len(fence):
                fence = None
            continue
        if fence is not None:
            continue
        for src in _IMAGE.findall(line):
            src = src.strip()
            if src.startswith("<") and src.endswith(">"):
                src = src[1:-1].strip()
            if src and src not in out:
                out.append(src)
    return out


def _media(fetch, cache, repo, tag, path, limit):
    """({url, sha256, size}, None) or (None, why)."""
    url = lib.media_url(repo, tag, path)
    if url not in cache:
        cache[url] = fetch(url, limit)
    data = cache[url]
    if data is None:
        return None, f"{path} isn't in {repo} at {tag}"
    if len(data) > limit:
        return None, f"{path} is more than {limit} bytes"
    return {"url": url, "sha256": lib.sha256_hex(data), "size": len(data)}, None


def media_fields(entry, tag, fetch, warnings):
    """(fields, problems): `thumbnail`, `screenshots` and `readme` for the listing at `tag`.
    A thumbnail or screenshot that is missing or too big is a problem for the whole entry;
    a missing README, or a README image that can't be used, is just left out."""
    pid, repo = entry["id"], entry["repo"]
    out, problems, cache = {}, [], {}
    if "thumbnail" in entry:
        m, why = _media(fetch, cache, repo, tag, lib.image_path(entry["thumbnail"], repo),
                        lib.MAX_IMAGE)
        if why:
            problems.append(f"thumbnail: {why}")
        else:
            out["thumbnail"] = m
    if entry.get("screenshots"):
        shots = []
        for i, ref in enumerate(entry["screenshots"]):
            m, why = _media(fetch, cache, repo, tag, lib.image_path(ref, repo), lib.MAX_IMAGE)
            if why:
                problems.append(f"screenshots[{i}]: {why}")
            else:
                shots.append(m)
        out["screenshots"] = shots
    if problems:
        return {}, problems
    readme_url = lib.media_url(repo, tag, "README.md")
    data = fetch(readme_url, lib.MAX_README)
    if data is None:
        return out, []
    if len(data) > lib.MAX_README:
        warnings.append(f"{pid}: README.md left out: more than {lib.MAX_README} bytes")
        return out, []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        warnings.append(f"{pid}: README.md left out: not UTF-8")
        return out, []
    images = {}
    for src in readme_images(text):
        if len(images) == lib.MAX_README_IMAGES:
            warnings.append(f"{pid}: README images past the first {lib.MAX_README_IMAGES} left out")
            break
        path = lib.image_path(src, repo)
        if path is None:
            continue
        m, why = _media(fetch, cache, repo, tag, path, lib.MAX_IMAGE)
        if why:
            warnings.append(f"{pid}: README image {src} left out: {why}")
        else:
            images[src] = m
    out["readme"] = {"url": readme_url, "sha256": lib.sha256_hex(data), "size": len(data),
                     "images": images}
    return out, []


def _fallback_icon(manifest):
    """The entry's own `icon` wins. Otherwise the first window's, or a pack's: a palette for
    themes, a pointer for cursors."""
    if manifest["windows"]:
        return manifest["windows"][0]["icon"]
    return "palette" if manifest["themes"] else "mouse-pointer"


def cursor_media(entry, manifest, tag, fetch, warnings):
    """The listing's `cursor_media`: thumbnails of the pack's first MAX_CURSOR_MEDIA cursors.
    Each is the cursor file itself (.cur or .png) at its raw URL, with its own hash and size;
    the client makes the picture. One that can't be used is left out."""
    out = []
    for path in manifest["cursors"][:MAX_CURSOR_MEDIA]:
        ref = lib.media_path(path, entry["repo"], spaces=True)
        if ref is None:
            warnings.append(f"{entry['id']}: cursor {path} left out: not a plain path")
            continue
        url = lib.media_url(entry["repo"], tag, ref)
        data = fetch(url, lib.MAX_IMAGE)
        if data is None or len(data) > lib.MAX_IMAGE:
            warnings.append(f"{entry['id']}: cursor {path} left out: not in {entry['repo']} at "
                            f"{tag} or over {lib.MAX_IMAGE} bytes")
            continue
        out.append({"url": url, "sha256": lib.sha256_hex(data), "size": len(data)})
    return out


def _listing(entry, packages, warnings, fetch):
    pid = entry["id"]
    versions, previews, newest, tag = [], [], None, None
    public = None
    for v in sorted(entry["versions"], key=lambda v: semver_key(v["version"])):
        ver = v["version"]
        zip_path = os.path.join(packages, lib.mirror_tag(pid, ver) + ".zip")
        if not os.path.isfile(zip_path):
            warnings.append(f"{pid} {ver} skipped: not mirrored yet")
            continue
        manifest, tree, sha, problems = lib.check_package(zip_path, entry, ver)
        if problems:
            warnings.append(f"{pid} {ver} skipped: {'; '.join(problems)}")
            continue
        item = {
            "version": ver, "url": lib.package_url(pid, ver), "sha256": sha, "tree": tree,
            "permissions": manifest["permissions"], "network": manifest["network"],
            "api": manifest["api"], "contents": manifest["contents"],
        }
        (previews if v.get("preview") is True else versions).append(item)
        newest, tag = manifest, v["tag"]
        if v.get("preview") is not True:
            public = (manifest, v["tag"])
    if not versions and not previews:
        return None
    # The store page everyone sees shows the newest public version's name and media.
    if public:
        newest, tag = public
    media, problems = media_fields(entry, tag, fetch, warnings)
    if not problems:
        thumbs = cursor_media(entry, newest, tag, fetch, warnings)
        if thumbs:
            media["cursor_media"] = thumbs
    if problems:
        warnings.append(f"plugins/{pid}.json skipped: {'; '.join(problems)}")
        return None
    return {
        "id": pid,
        "name": newest["name"],
        "author": newest["author"] or entry["owner"],
        "description": entry.get("description", ""),
        "icon": entry.get("icon") or _fallback_icon(newest),
        "repo": entry["repo"],
        "elevated": entry["elevated"],
        "versions": versions,
        **({"preview_versions": previews} if previews else {}),
        **media,
    }


def _signed(kind, path, rel, keys, warnings, check_path):
    try:
        obj = _load(path)
    except (OSError, ValueError) as e:
        warnings.append(f"{rel} refused: {e}")
        return None
    why = lib.shape_problems(kind, obj) or check_path(obj)
    if not why and not lib.verify(kind, obj, keys):
        why = ["its signature doesn't verify against keys/approvers.txt"]
    if why:
        warnings.append(f"{rel} refused: {'; '.join(why)}")
        return None
    return obj


def approval_path_problems(rel, obj):
    want = f"approvals/{obj.get('id')}/{obj.get('version')}.json"
    return [] if rel == want else [f"it signs {obj.get('id')} {obj.get('version')}, not {rel}"]


def pass_path_problems(rel, obj):
    want = f"passes/{obj.get('login')}.json"
    return [] if rel == want else [f"it is the pass of {obj.get('login')}, not {rel}"]


def standing_path_problems(rel, obj):
    want = f"standing/{obj.get('id')}.json"
    return [] if rel == want else [f"it is the standing approval of {obj.get('id')}, not {rel}"]


TIME = "%Y-%m-%dT%H:%M:%SZ"
REFRESH = datetime.timedelta(hours=24)


def git_listed(root):
    """`{id: "YYYY-MM-DDTHH:MM:SSZ"}`: when the commit that first added plugins/<id>.json was
    made, in UTC. `{}` if git can't say."""
    try:
        r = subprocess.run(["git", "-C", root, "log", "--diff-filter=A", "--no-renames", "--format=@%cI",
                            "--name-only", "--", "plugins/"],
                           capture_output=True, check=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as e:
        why = e.stderr.decode("utf-8", "replace").strip() if getattr(e, "stderr", None) else e
        print(f"::warning::{lib.log_safe(f'listed dates left out: git log failed: {why}')}",
              file=sys.stderr)
        return {}
    out, when = {}, None
    for line in r.stdout.decode("utf-8", "replace").splitlines():
        if line.startswith("@"):
            try:
                when = datetime.datetime.fromisoformat(line[1:]).astimezone(datetime.UTC)
            except ValueError:
                when = None
            continue
        m = re.fullmatch(r"plugins/([^/]+)\.json", line)
        if m and when is not None:
            stamp = when.strftime(TIME)
            # A file added more than once (removed, then added back) keeps its first add.
            out[m.group(1)] = min(stamp, out.get(m.group(1), stamp))
    return out


def popularity(pid, versions, counts, baseline):
    """The larger of `count - baseline` (never below 0) for the newest two of `versions` (the
    listing's public versions, oldest first)."""
    best = 0
    for v in versions[-2:]:
        tag = lib.mirror_tag(pid, v["version"])
        best = max(best, counts.get(tag, 0) - baseline.get(tag, 0))
    return best


def _count(n):
    """True if `n` is a count: an int (not a bool) of at least 0."""
    return isinstance(n, int) and not isinstance(n, bool) and n >= 0


def _counts(obj):
    """`obj` if it is `{tag: count}`, else None."""
    ok = isinstance(obj, dict) and all(isinstance(k, str) and _count(n) for k, n in obj.items())
    return obj if ok else None


def load_baseline(root, warnings):
    """popularity-baseline.json's `counts`, or None if there is no usable one."""
    path = os.path.join(root, "popularity-baseline.json")
    if not os.path.isfile(path):
        return None
    try:
        obj = _load(path)
    except (OSError, ValueError) as e:
        warnings.append(f"popularity-baseline.json refused: {e}")
        return None
    counts = _counts(obj.get("counts")) if isinstance(obj, dict) else None
    if counts is None:
        warnings.append("popularity-baseline.json refused: it needs \"counts\": {tag: number}")
    return counts


def _parse_time(s):
    try:
        return datetime.datetime.strptime(s, TIME)
    except (TypeError, ValueError):
        return None


def _previous_popularity(previous):
    """(`{id: popularity}`, `popularity_at` or None) from the previous index."""
    if not isinstance(previous, dict):
        return {}, None
    out = {}
    for key in ("plugins", "preview"):
        listings = previous.get(key)
        for l in listings if isinstance(listings, list) else []:
            if isinstance(l, dict) and isinstance(l.get("id"), str) and \
                    _count(l.get("popularity")):
                out[l["id"]] = l["popularity"]
    at = previous.get("popularity_at")
    return out, at if isinstance(at, str) else None


def build(root, packages, generated, fetch=http_fetch, counts=None, previous=None, listed=None):
    """(index, warnings): the index object and one line per thing left out. `fetch(url, limit)`
    returns at most `limit + 1` bytes of a raw.githubusercontent.com file, or None if it isn't
    there; it raises FetchError otherwise. `counts` is `{mirror tag: downloads}` (None: not
    known this run), `previous` the previous index, `listed` `{id: time}` (None: from git)."""
    warnings = []
    if listed is None:
        listed = git_listed(root)
    baseline = load_baseline(root, warnings)
    live = {}
    keys = lib.load_approvers(os.path.join(root, "keys", "approvers.txt"))
    plugins, hidden = [], []
    for path in sorted(glob.glob(os.path.join(root, "plugins", "*.json"))):
        file_id = os.path.basename(path)[:-len(".json")]
        try:
            entry = _load(path)
        except (OSError, ValueError) as e:
            warnings.append(f"plugins/{file_id}.json skipped: {e}")
            continue
        problems = lib.check_entry(entry, file_id)
        if problems:
            warnings.append(f"plugins/{file_id}.json skipped: {'; '.join(problems)}")
            continue
        listing = _listing(entry, packages, warnings, fetch)
        if listing:
            live[listing["id"]] = popularity(listing["id"], listing["versions"], counts or {},
                                             baseline or {})
            if listing["id"] in listed:
                listing["listed"] = listed[listing["id"]]
        if listing and entry.get("hidden") is True:
            # Hidden: every version is for testers, in the one list old clients don't read.
            listing["versions"] += listing.pop("preview_versions", [])
            listing["versions"].sort(key=lambda v: semver_key(v["version"]))
            hidden.append(listing)
        elif listing:
            plugins.append(listing)

    approvals = []
    for path in sorted(glob.glob(os.path.join(root, "approvals", "*", "*.json"))):
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        obj = _signed("approval", path, rel, keys, warnings,
                      lambda o, rel=rel: approval_path_problems(rel, o))
        if obj:
            approvals.append(obj)
    passes = []
    for path in sorted(glob.glob(os.path.join(root, "passes", "*.json"))):
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        obj = _signed("pass", path, rel, keys, warnings,
                      lambda o, rel=rel: pass_path_problems(rel, o))
        if obj:
            passes.append(obj)
    standing = []
    for path in sorted(glob.glob(os.path.join(root, "standing", "*.json"))):
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        obj = _signed("standing", path, rel, keys, warnings,
                      lambda o, rel=rel: standing_path_problems(rel, o))
        if obj:
            standing.append(obj)
    revoked = None
    rpath = os.path.join(root, "revoked.json")
    if os.path.isfile(rpath):
        revoked = _signed("revoked", rpath, "revoked.json", keys, warnings, lambda o: [])
    testers = []
    tpath = os.path.join(root, "testers.json")
    if os.path.isfile(tpath):
        try:
            tobj = _load(tpath)
            why = lib.testers_problems(tobj)
        except (OSError, ValueError) as e:
            why = [str(e)]
        if why:
            warnings.append(f"testers.json refused: {'; '.join(why)}")
        else:
            testers = tobj["testers"]
    out = {"generated": generated, "plugins": plugins, "approvals": approvals,
           "passes": passes, "standing": standing, "revoked": revoked}
    carried, at = _previous_popularity(previous)
    then, now = _parse_time(at), _parse_time(generated)
    if baseline is None:
        values, at = {}, None
    elif counts is not None and (then is None or now is None or then > now
                                 or now - then >= REFRESH):
        values, at = live, generated
    else:
        values = {pid: carried.get(pid, n if counts is not None else 0) for pid, n in live.items()}
    for listing in plugins + hidden:
        listing["popularity"] = values.get(listing["id"], 0)
    if at is not None:
        out["popularity_at"] = at
    # Only when there is something, so an index without testers keeps its old bytes.
    if hidden:
        out["preview"] = hidden
    if testers:
        out["testers"] = testers
    return out, warnings


def render(index):
    """The exact index.json bytes: ASCII, sorted keys, one trailing newline."""
    return (json.dumps(index, indent=1, sort_keys=True, ensure_ascii=True) + "\n").encode()


def keep_time(index, previous_bytes):
    """`index` with the previous index's `generated` if nothing else differs."""
    try:
        old = json.loads(previous_bytes)
    except ValueError:
        return index
    if isinstance(old, dict) and dict(old, generated=None) == dict(index, generated=None):
        return dict(index, generated=old["generated"])
    return index


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", required=True)
    ap.add_argument("--packages", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--previous")
    ap.add_argument("--generated")
    ap.add_argument("--counts")
    a = ap.parse_args(argv)
    key = os.environ.get("INDEX_KEY", "").encode()
    if not key:
        print("build_index: INDEX_KEY isn't set", file=sys.stderr)
        return 1
    generated = a.generated or datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    notes, counts, previous_bytes, previous = [], None, None, None
    if a.counts:
        try:
            counts = _counts(_load(a.counts))
            if counts is None:
                notes.append(f"{a.counts}: not {{tag: number}}; popularity carried over")
        except (OSError, ValueError) as e:
            notes.append(f"{a.counts} unreadable ({e}); popularity carried over")
    if a.previous and os.path.isfile(a.previous):
        with open(a.previous, "rb") as f:
            previous_bytes = f.read()
        try:
            previous = json.loads(previous_bytes)
        except ValueError:
            previous = None
    try:
        index, warnings = build(a.root, a.packages, generated, counts=counts, previous=previous)
    except FetchError as e:
        print(f"build_index: {lib.log_safe(e)}", file=sys.stderr)
        return 1
    for w in map(lib.log_safe, notes + warnings):
        print(f"::warning::{w}" if os.environ.get("GITHUB_ACTIONS") else f"warning: {w}",
              file=sys.stderr)
    if previous_bytes is not None:
        index = keep_time(index, previous_bytes)
    data = render(index)
    sig = lib.sign_bytes(lib.INDEX_PREFIX, data, key)
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "index.json"), "wb") as f:
        f.write(data)
    with open(os.path.join(a.out, "index.json.sig"), "w", encoding="ascii") as f:
        f.write(sig + "\n")
    print(f"index: {len(index['plugins'])} plugins, {len(index['approvals'])} approvals, "
          f"{len(index['passes'])} passes, revoked {'seq ' + str(index['revoked']['seq']) if index['revoked'] else 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
