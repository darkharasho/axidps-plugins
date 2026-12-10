## Verification checklist

This pull request asks for verification (`"verify": true`). The owner reviews the unpacked
files of each version at the tree hash in the registry check comment, and approves a version
only if all of these hold:

- [ ] **Readable source.** The package's code is readable. Minified or bundled code is only
      allowed with its source next to it in the package.
- [ ] **Every network domain explained.** Each host in `network` is listed in the README with
      what the plugin sends there and gets back.
- [ ] **Every deeper permission explained.** Each of `fight-live`, `world`, `position`, `enemies`, `textures`,
      `combat`, `logs`, `build`, `gw2api` or `files` the manifest asks for is explained in the README, with what it does in game.
- [ ] **GW2 API scopes match.** With `gw2api`, each GW2 API permission in the manifest's
      `gw2api` list is one the plugin uses, and the README says what it reads with it. Nothing
      broader than the plugin needs (no `wallet` or `inventories` for a raid timer).
- [ ] **Files match the README.** With `files`, the README says what the plugin downloads, from which
      hosts, and what it keeps; every `network` host a download uses (redirects too) is listed.
- [ ] **What leaves the machine.** With `position`, `combat`, `logs`, `build` or `gw2api`, nothing derived from
      them is sent to a `network` host unless the README says so. A `logs` uploader names the
      site it uploads to and says whether it uploads every log or only ones the player picks.
- [ ] **`fight-live` is needed.** With `fight-live`, the plugin shows something that's no use
      3 seconds late (a live meter). A recap, log or stats page needs only `fight`.
- [ ] **Follows the [AxiDPS tenets](https://dps.axi.link/docs/tenets/).** Every answer is no:
  - [ ] **Does it tell you to act right now?** No alert, sound, voice, flash, toast, colour
        change or countdown that fires on something in the fight and nudges the player to
        re-apply, dodge, move, cleanse or press something.
  - [ ] **Does it show something you couldn't otherwise see?** No other subgroups' boons, no
        exact time left on buffs, no other players' cooldowns, no hidden buffs. Your own
        subgroup only as the party view shows it.
  - [ ] **Does it show the enemy's make-up during the fight?** With `enemies` or `combat`, no live
        enemy classes, specs, positions or cooldowns (a live count is fine). Recaps after the
        fight are fine.
  - [ ] **Does it play for you?** No rotation helper during real fights (practice tools used
        out of combat are fine), no timers on enemy casts, no input on the player's behalf.
  - [ ] **Would a player without it be worse off in that fight?**
- [ ] **World markers are the player's choice.** With `world`, markers come from something the
      player set up or turned on, and a squad-wide marker (commander, squad mates) can be turned
      off in the plugin.
- [ ] **ArenaNet's third-party tool policy.** Nothing in it breaks the policy. That means no
      automation, no input on the player's behalf and no reading game memory beyond what
      axidps gives a plugin.
- [ ] **What it does.** The README has a short "what it does" section.

When everything checks out, the owner runs this on their machine:

```
tools/registry/approve <id> <version> [--grant world,position]
```

The tool recomputes the tree hash, shows the manifest, signs with the approver key and pushes
`approvals/<id>/<version>.json` on a branch for the owner to merge. Each approval is for one
exact version and tree hash. A new version is Unverified until it is approved too. Until then
the store keeps offering the last approved version and shows "update awaiting review".
