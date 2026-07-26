# Mod repository structure

This is the file layout and JSON schema a repository has to serve to work as a TavernLauncher mod source. It applies to this repo and to any third-party source a user adds under **Manage Sources**.

There's no build server and no required GitHub Actions. A repository is just static JSON files at stable URLs. Generate them however you like, with a script, a CI job, or by hand. How this repo generates and checks them is a separate doc, [SUBMITTING.md](SUBMITTING.md).

## A repository is one base URL

Every source is identified by one base URL, the raw-content root its files hang off. For a GitHub repo served over raw.githubusercontent.com that's:

```
https://raw.githubusercontent.com/<user>/<repo>/<branch>
```

Everything else is a fixed path under that base. The base URL is exactly what a user pastes into **Add source**.

## Files the launcher reads

```
<base>/repository.json                                the compiled index (required)
<base>/manifests/<author>/<repo>/<version>.json       one per published version
<base>/manifests/<author>/<repo>/latest.json          highest version overall
<base>/manifests/<author>/<repo>/latest.<major>.json  highest version in that major
```

`repository.json` is the only file fetched during normal browsing, the whole catalogue in one request, so static hosting never needs a directory listing. It's a slim discovery index: enough to list mods and pick a version, but no install-critical data. The per-version files are the authoritative full record and are immutable, keep the old ones forever. The `latest` files are pointers, each a copy of one `<version>.json`, so a mod can be fetched by id with a plain GET and no API call.

The launcher browses from `repository.json`, then fetches a mod's per-version manifest only when it actually installs, deriving the URL from the id and version (`manifests/<author>/<repo>/<version>.json`). So `download_url`, `sha256`, and the dependency lists live in exactly one place, the manifest, and can never drift from a copy in the index.

Folder names come from the id, so they aren't free-form. See the id rule below.

## repository.json

```jsonc
{
  "index_version": 1,             // schema version of this index file
  "mods": {
    "<id>": {                     // e.g. "ExampleDev.ExampleMod"
      "<major>": {                // key is the major version as a string: "1", "2"
        "name": "Example Mod",
        "author": "ExampleDev",
        "description": "Does something useful.",
        "client_side": true,
        "server_side": true,
        "versions": ["1.0.0", "1.2.0"]   // every release in this major
      },
      ...
    },
    ...
  }
}
```

`index_version` is the schema version of this index file. It's separate from the `manifest_version` on the per-version manifests below: the index and the manifest are different schemas and version independently, so a launcher that doesn't recognise the index version skips the whole file rather than mis-reading it.

Under `mods`, keyed by id, then by major version as a string. One entry per major. A mod with 1.4.0 and 2.1.0 out has both a `"1"` and a `"2"` entry, because a dependency locked to major 1 still has to resolve after major 2 ships. Each entry carries the discovery fields (`name`, `author`, `description`, `client_side`, `server_side`, taken from the highest release in that major) and `versions`, the list of every release in the major. The highest is `max(versions)`; that's the default install, and resolution picks the highest version at or above a dependency's minimum. The full manifest for any of those versions is one fetch away at `manifests/<author>/<repo>/<version>.json`.

## Manifest

This is the shape of the per-version files and the `latest*.json` pointers (not `repository.json`, which carries only the slim summary above).

```jsonc
{
  "manifest_version": 1,

  "id": "ExampleDev.ExampleMod",
  "name": "Example Mod",
  "version": "1.2.0",
  "author": "ExampleDev",
  "description": "Does something useful.",

  "client_side": true,
  "server_side": true,

  "dependencies": {
    "SomeDev.UtilKit": "1.2.0"
  },

  "library_dependencies": [
    {
      "name": "ExampleLib",
      "download_url": "https://github.com/SomeVendor/ExampleLib/releases/download/v2.0.0/ExampleLib.dll",
      "sha256": "<64-char lowercase hex>",
      "filename": "ExampleLib.dll"
    }
  ],

  "download_url": "https://github.com/ExampleDev/ExampleMod/releases/download/v1.2.0/ExampleMod.dll",
  "sha256": "<64-char lowercase hex>",
  "filename": "ExampleMod.dll"
}
```

### Field rules

The launcher's parser enforces all of these.

| Field                         | Rule                                                                                                                                                                                                                                    |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `manifest_version`            | Integer. This build supports major `1`. A manifest with a different major is skipped, not mis-parsed, so the schema can grow later without breaking older launchers.                                                                    |
| `id`                          | `"<github-user>.<github-repo>"`, the mod's GitHub `owner/repo` with the `/` turned into a `.`. GitHub usernames can't contain a dot, so the text before the first dot is always the author. No path separators, no `.` or `..` segment. |
| `name`                        | Display name. Defaults to `id`.                                                                                                                                                                                                         |
| `version`                     | Exactly `MAJOR.MINOR.PATCH`, three plain integers. No pre-release or build suffix.                                                                                                                                                      |
| `author`                      | Display author. Defaults to the text before the first dot in `id`.                                                                                                                                                                      |
| `description`                 | Free text.                                                                                                                                                                                                                              |
| `client_side` / `server_side` | Booleans, at least one `true`. Controls which browse list the mod shows up in. The client launcher lists client-side mods, the server launcher lists server-side ones.                                                                  |
| `dependencies`                | `{}` or a map of other mod ids to a minimum version. Resolved by minimum-required-version with a major lock: candidates in the same major at or above the minimum, highest one wins. Always present, use `{}` for none.                 |
| `library_dependencies`        | `[]` or a list of pinned third-party files (below). Always present, use `[]` for none.                                                                                                                                                  |
| `download_url`                | Direct `https://` URL to the mod's single `.dll`. Submissions to this repo also require it to be a github.com release asset under the id's `owner/repo` (see SUBMITTING.md).                                                              |
| `sha256`                      | Lowercase hex SHA-256 of the file at `download_url`. The launcher downloads to a temp file, hashes it, and refuses to install on a mismatch.                                                                                            |
| `filename`                    | Optional. The bare filename the `.dll` is saved as in `Mods/`, no directories or `/`, `\`, `.`, `..`. Defaults to `"<id>.dll"`.                                                                                                         |

### dependencies vs library_dependencies

Two separate things:

- `dependencies` are other mods, by id. They're manifests in some repo, install into `Mods/`, and get full version-range resolution and conflict detection. Use this to depend on another community mod.
- `library_dependencies` are pinned third-party files a mod links against, like an audio codec or other support library that isn't itself a mod. They install into `UserLibs/` at the exact file you pin (`filename` plus `sha256`), with no version resolution and no ownership check. Its `download_url` must still be `https://`, it just isn't restricted to your own repo. You're pinning a specific external build you tested against.

Two mods pinning the same `filename` with the same `sha256` install it once. The same `filename` with a different `sha256` is a conflict, and neither installs.

### Install destinations

The manifest picks the filename, never the folder. Mods always go to `Mods/`, libraries to `UserLibs/`. That plus the bare-filename rule is what stops a manifest writing anywhere else on disk, and the launcher re-checks every filename right before writing, even for a repo it's never validated.

## Sidecar files

When the launcher installs something it writes a small record next to it, so it (and a future native installer) can tell what's present without re-reading any repo:

```
<game>/Mods/<id>.meta.json         { id, version, sha256, source_repo, filename, client_side, server_side }
<game>/Mods/<filename>.meta.json   { filename, sha256, download_url }   for each installed library
```

You never write these, they're an install artifact, documented here so the on-disk footprint is covered.
