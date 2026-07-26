# Submitting a mod

This is about this repo, the default index every launcher trusts. It covers how a submission gets checked, who signs off, and how to get your mod in.

If you'd rather host your own source that users add by hand, you don't need any of this, just serve the layout in [REPO_STRUCTURE.md](REPO_STRUCTURE.md). This repo is one such source, it only adds a review process on top.

## Why there's a review

A mod is a `.dll` that runs in the game with full access to the player's machine. Every launcher trusts the default source, so anything merged here is something we're vouching for. Two layers guard that:

1. Automated validation catches the mechanical mistakes.
2. A human reviews it before merge for everything automation can't.

A source a user adds themselves gets neither, which is why the launcher flags it as unverified. The point of the default repo is that it's been through both.

## Layer 1: automated validation

When you open a submission the tooling checks it and rejects anything that fails:

- **PR shape**: a submission opened from a fork must **add exactly one file**, your new manifest under `submissions/<author>.<repo>/<version>.json`, and change nothing else. A PR that also edits tooling, workflows, `repository.json`, or another mod's manifest is rejected automatically. To submit or update several mods, open a separate PR for each.

It then checks the manifest against the schema in [REPO_STRUCTURE.md](REPO_STRUCTURE.md) and rejects anything that fails:

- **id format**: `"<github-user>.<github-repo>"` matching your real GitHub `owner/repo`, with no path-dangerous segment (`/`, `\`, `.`, `..`). Every by-id lookup and the on-disk path come from the id, so this is a hard gate.
- **filename** is a bare basename, for the mod and every library. No directory part.
- **manifest_version** is present and one this repo emits (currently `1`).
- **version** is exactly three integers, no pre-release or build suffix.
- at least one of **client_side / server_side** is true.
- **download_url**: every `download_url` (the mod and each library) must be `https://`. The mod's own `download_url` also has to be a release asset under your own repo. You can't ship someone else's binary as the mod itself.
- **sha256 integrity**: the tool downloads `download_url` and every `library_dependencies.download_url`, hashes each, and checks it against the manifest. A mismatch is rejected. This is also where the real hashes get confirmed, see below.
- **malware scan**: every file goes through VirusTotal (around 70 antivirus engines). The result is reported for the maintainer to weigh, not an automatic gate. Game mods trip AV heuristics all the time because they patch memory at runtime, so a hit means a closer look rather than an instant no. A maintainer can set a hard threshold, but by default the scan reports and the human decides. Runs when the repo has a `VIRUSTOTAL_API_KEY` set, everything else runs regardless.

Libraries are treated differently on purpose: a `library_dependencies` download_url isn't ownership-checked, because the whole point is pinning a third-party project nobody here owns (a shared codec, say). It still has to be `https://`, and its `sha256` is still verified.

Either way, the checks post a comment on your PR with the full result, pass or fail, so you always see the outcome without opening the Actions log. A failure lists exactly what to fix. Push an update and the checks (and the comment) refresh automatically.

## Layer 2: human review

Automation can confirm a hash, not whether the mod or its dependencies are trustworthy. That's a judgement call:

> Every merge to `main` needs a maintainer's review and approval.

No submission merges by automation alone. A maintainer looks at what the mod does, where its dependencies come from, and whether the library URLs point somewhere sensible. Passing Layer 1 is necessary, not enough.

## How to submit

1. **Publish your mod** as a GitHub release on your own repo, with the `.dll` as a release asset at a stable URL. If it needs any pinned libraries, upload those to the release too (see [REPO_STRUCTURE.md](REPO_STRUCTURE.md) on `library_dependencies`) or locate the published .dll in another GitHub repository.
2. **Write your manifest** following [REPO_STRUCTURE.md](REPO_STRUCTURE.md). Copy [`submissions/TEMPLATE.json`](../submissions/TEMPLATE.json) as a starting point and move it to `submissions/<author>.<repo>/<version>.json`. Your `id` is your `owner/repo` with the `/` turned into a `.`. Fill in the `download_url` for the mod and each library; you can leave the `sha256` fields as a placeholder for the next step.
3. **Fill in the hashes.** From a clone of this repo, run:
    ```
    python tools/modindex.py fill-hashes submissions/<id>/<version>.json
    ```
    It downloads each file your manifest points at and writes its real `sha256` in. (You can also compute them by hand if you prefer, e.g. `sha256sum`.) Do this _after_ the release is published, since it fetches the actual files.
4. **Open a pull request** that adds it under `submissions/<id>/<version>.json`, e.g. `submissions/ExampleDev.ExampleMod/1.2.0.json`. Drop only your manifest, don't touch `repository.json`, `manifests/`, or the pointers. Those are generated.
5. **Automated validation runs** on the PR. It re-downloads every file and verifies the hashes, so if you change a build, re-run `fill-hashes` and push again. Fix anything it flags.
6. **A maintainer reviews, approves, and merges.**
7. **On merge** the compiler moves your manifest into `manifests/<author>/<repo>/<version>.json`, regenerates the `latest.json` / `latest.<major>.json` pointers, and rebuilds `repository.json`. Your mod is live for every launcher on the next index refresh.

### About the hashes

The `sha256` values are yours to commit: they pin the exact bytes that ship, and a maintainer approves that specific hash before it merges. Validation re-downloads and verifies them, so a manifest with a wrong or stale hash can't pass and nothing ships unverified. `fill-hashes` just saves you computing them by hand.

### Updating a mod

Same flow with a new `version`. Old per-version manifests stay forever, since a server pinned to an older version still has to resolve it. The pointers and `repository.json` move forward to your newest release.

---

The validation and compiler tooling lives in [tools/modindex.py](../tools/modindex.py) and runs from [.github/workflows/](../.github/workflows/): validate on every submission PR (Layer 1), build on merge to `main` (the compiler). A third-party source needs none of it, only the layout in [REPO_STRUCTURE.md](REPO_STRUCTURE.md). The policy here, that schema plus mandatory human review, is fixed regardless.
