# Publishing a plugin

The axidps plugin store lists the plugins in this repository. To publish yours, open a pull
request that adds `plugins/<id>.json`.

## 1. Make the package

- Check the plugin folder with `axidps plugin check <folder>`. It must print `ok`.
- Zip the folder's contents so that `axidps-plugin.json` sits at the root of the zip, not
  inside a subfolder.
- Limits: at most 500 files and 5 MB unpacked. Use plain files and folders only (no
  symlinks), with `/`-separated names and no `..`, absolute paths, `\` or `:`. Two names that
  differ only in case aren't allowed, and neither is a top-level `_sdk` folder.
- Ids starting with `axidps.` are reserved for bundled plugins.

## 2. Publish a GitHub release

Create a release in your own repository and attach the zip as an asset. You, or a maintainer
listed in your entry, must publish it. CI checks the release's author.

## 3. Open a pull request

Add `plugins/<id>.json`, with the file name matching the id:

```json
{
  "id": "example.dps-card",
  "owner": "your-github-login",
  "maintainers": [],
  "repo": "your-github-login/dps-card",
  "description": "Your DPS, big.",
  "icon": "chart",
  "versions": [{"version": "1.2.0", "tag": "v1.2.0", "asset": "dps-card.zip"}],
  "verify": false,
  "elevated": ["textures"]
}
```

- `owner` must be you, the account that opens the first pull request for the id. That claims
  the id. Only the owner and `maintainers` can change the entry later, and only the owner can
  hand it to someone else.
- `versions` are permanent once merged. To fix a release, publish a new version and add it to
  the list.
- `elevated` is required: the deeper permissions the plugin needs (see below), or `[]` for
  none. It must equal the deeper permissions in each new version's manifest.
- `description` (up to 300 characters) and `icon` are optional. `icon` is any icon on
  [axidps's icon list](https://github.com/darkharasho/axidps/blob/main/docs/plugins/icons.md), by
  its Lucide name, such as `footprints`. The older names `chart`, `grid`, `sliders` and `columns`
  still work. axidps before 1.1 shows a plug for the newer names. Without `icon`, the first
  window's icon is used. A pack with no windows gets `palette` (themes) or `mouse-pointer` (cursors).
- `thumbnail` and `screenshots` are optional. See [Store page](#store-page-thumbnail-screenshots-and-readme).

CI downloads each new version's zip and checks it the way an install would. It comments the
tree hash, the SHA-256, the permissions and the network hosts. A pull request that asks only
for basic permissions (`fight`, `squad`, `game`), doesn't ask for verification and passes every check is merged
automatically.

## Content-only packs

A pack can hold only content: themes, fonts or cursors, with no window and no code. Set `"api": 2`
and list the files in the manifest:

- `themes`: up to 8 `.json` theme files. Each theme's `id` must be different within the pack.
- `fonts`: up to 4 `.woff2` or `.ttf` files, at most 512 KB each and 1 MB together.
- `cursors`: `.cur` or `.png` files.

`windows` can be `[]` when the pack lists at least one theme or cursor. A pack like this asks for
no permission, so it needs no review: if it passes the checks, it is merged automatically.
The store shows it with a **No code** badge. CI checks every theme file (colours, contrast, fonts)
and lists each problem by file name. Each version in the store lists what it contains, and a
cursor pack shows a thumbnail of its first 6 cursors.

Once merged, the registry mirrors the zip to its own release `<id>@<version>`, so installs keep
working even if your repository changes. The version then appears in the store as Unverified.

## Store page: thumbnail, screenshots and README

The store shows each plugin as a row with an optional thumbnail. Clicking it opens the plugin's
page, which shows its screenshots and its README.

```json
  "thumbnail": "media/thumb.png",
  "screenshots": ["media/overview.png", "https://github.com/your-github-login/dps-card/blob/main/media/settings.webp"]
```

- `thumbnail` is one image, shown at 16:9 (about 128 px wide in the list). Without it, the
  store shows the icon in its place.
- `screenshots` is a list of up to 6 images. The first is the large one on the plugin's page.
- Each is a path in your repository, from its root (like `media/thumb.png`), or an https link
  into the same repository: `https://raw.githubusercontent.com/<repo>/<ref>/<path>` or
  `https://github.com/<repo>/blob/<ref>/<path>` (or `/raw/`). Paths use `A-Z a-z 0-9 . _ + -`
  and `/`, with no `..`. Links to other repositories or other sites aren't allowed.
- Images must be `.png`, `.jpg`, `.jpeg`, `.webp` or `.gif`, at most 2 MB each.
- The README is `README.md` at the root of your repository. It's optional, and it can be at
  most 256 KB. A README that's missing or too big is just left off the page.
- The README's images (`![alt](path)`) are shown if they're paths in your repository or links
  into it, as above. The first 12 are shown. Images from other sites, `data:` images, other
  file types, and images that are missing or bigger than 2 MB are left out. Raw HTML in the
  README isn't shown, and links show where they go but don't open from the store.

All of these files are read from your repository at the tag of your newest listed version,
whatever branch or tag a link names. To change them, publish a new version. The index records
each file's SHA-256, and axidps refuses a file that doesn't match, so don't move a tag after
it's listed. If the thumbnail or a screenshot is missing at that tag, or bigger than 2 MB, the
plugin is left out of the store until that's fixed, with a warning in the registry's Publish
run.

## Later versions: just publish a release

After the first pull request, you don't need one per version. Every hour the registry looks at
your repository's releases and lists a new one by itself when:

- it is published (not a draft or pre-release) by you or a maintainer;
- its tag is `v` and a version newer than every listed one, like `v1.3.0`;
- it has an asset with the same name as your newest listed version's (`dps-card.zip`);
- it passes the same package checks as a pull request;
- its manifest asks for no permission and no network host that your newest listed version
  didn't ask for.

A release that asks for more is skipped, with a warning in the registry's Publish run. Add it
with a pull request as in step 3. Set `"auto": false` in your entry to turn this off.

## Verification and deeper permissions

Set `"verify": true` to ask for verification. The owner reviews the package against
[the checklist](verification.md). A verified version gets the Verified badge.

The deeper permissions are `fight-live`, `world`, `position`, `enemies`, `textures`, `combat`, `logs`,
`build`, `gw2api` and `files`. `fight-live` gives the fight numbers as they happen (with plain
`fight` they come 3 seconds late); ask for it only if the plugin needs them mid-fight, and the
review checks that use against the [AxiDPS tenets](https://dps.axi.link/docs/tenets/). `files` gives the plugin a folder on the player's PC (up to 1 GB) for what it
downloads from its `network` hosts and what the player picks. `gw2api` hands the plugin GW2 API subtokens for the player's account,
limited to the GW2 API permissions the manifest's `gw2api` field lists (like
`"gw2api": ["account", "wallet"]`); list only the ones the plugin uses. A version
that asks for any of them can still be listed, but it won't load until the owner approves it.
When the owner approves a version (it gets Verified), the plugin also gets a **standing
approval** for those permissions. Every later version that asks for no more loads with them as
soon as it is listed; only a version that asks for more needs a new review. The store shows it as **Permissions approved**
rather than Verified, because nobody read that version's code.
A version that asks for a new GW2 API permission in `gw2api` (or a new permission or network
host) isn't listed by itself: it needs a pull request the owner merges.
A new standing approval replaces the old one and revokes it, so a narrower grant takes effect
everywhere.


List the ones your plugin needs in the entry's `"elevated"`, for example
`"elevated": ["textures"]`, or `[]` if it needs none. CI fails a new version whose manifest asks
for a different set of deeper permissions than `elevated` lists. The owner's approval grants
what `elevated` lists by default.

## Developer passes

To test deeper permissions on your own machine before review, run `axidps plugin dev-key`.
Send the public key it prints and your GitHub login to the owner. A pass works only with
developer mode on, for plugins loaded from your own plugins folder whose ids it lists, and only
until it expires (90 days by default).

## Testers: hidden plugins and preview versions

The owner keeps a list of store testers in `testers.json`. Testers see two things nobody else
does:

- **A hidden plugin.** Add `"hidden": true` to the entry and the whole listing is for testers
  only. Remove it when the plugin goes public.
- **A preview version.** Add `"preview": true` to one version, as in
  `{"version": "0.2.0-beta.1", "tag": "v0.2.0-beta.1", "asset": "card.zip", "preview": true}`.
  Everyone else keeps being offered the newest version without it. Remove the flag to release
  that version to everyone.

A preview version, or any version of a hidden plugin, may be a GitHub pre-release. Any other
version must be a full release. Listing new versions automatically still skips pre-releases, so
add previews with a pull request. Testers update across previews to the release
(`0.2.0-beta.1`, `0.2.0-beta.2`, `0.2.0`). Approvals work the same as for any version: a preview
that asks for deeper permissions needs one before it loads.

Hidden isn't secret. The index and your repository are public; hiding just keeps a plugin out of
everyone else's store.

To become a tester, run `axidps plugin dev-key` and send the key and your GitHub login to the
owner (the same key as a developer pass). The owner adds you with
`tools/registry/testers add <login> --key <key>`, which pushes a `testers/<login>` branch for a
pull request. Only the owner's pull requests can change `testers.json`.

## Popularity and listing date

Each listing in the index has two extra values the Marketplace uses to sort. Players never see
either number, and the download counts are approximate (the owner's approvals also download the
mirror and add to them).

- **`popularity`.** For each of the newest two public versions, the downloads of its mirrored zip
  minus that version's baseline count (never below 0). The larger of the two is used. Counts are
  refreshed at most once a day; runs in between keep the last values.
- **`popularity-baseline.json`.** Sits in the registry root, as
  `{"counts": {"<id>@<version>": <downloads>}}`: the download count of each mirrored zip when the
  baseline was taken. Without a usable baseline, popularity is 0. A file that can't be read only
  adds a warning.
- **`listed`.** The date and time (UTC) of the commit that first added `plugins/<id>.json`.
