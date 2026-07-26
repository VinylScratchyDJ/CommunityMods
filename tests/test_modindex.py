"""
Tests for tools/modindex.py, the repository's validation rules and index
compiler. Pure and offline: structural validation and the build/compile path
touch no network (only `validate`'s hash/VirusTotal steps do, and those are not
exercised here). Run from the repo root:  python -m unittest -v  or
python tests/test_modindex.py
"""

import argparse
import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import modindex as mi


def manifest(mod_id="Owner.Repo", version="1.0.0", **over):
    # tolerate a deliberately malformed id (no dot) so tests can build one
    author, repo = (mod_id.split(".", 1) + ["Repo"])[:2]
    d = {
        "manifest_version": 1,
        "id": mod_id,
        "name": repo,
        "version": version,
        "author": author,
        "description": "",
        "client_side": True,
        "server_side": True,
        "dependencies": {},
        "library_dependencies": [],
        "download_url": f"https://github.com/{author}/{repo}/releases/download/v{version}/{repo}.dll",
        "sha256": "a" * 64,
        "filename": f"{repo}.dll",
    }
    d.update(over)
    return d


class Structure(unittest.TestCase):
    def test_valid_manifest_passes(self):
        self.assertEqual(mi.validate_structure(manifest()), [])

    def test_rules_reject(self):
        cases = {
            "manifest_version": manifest(manifest_version=2),
            "bad id": manifest("noseparator"),
            "bad version": manifest(version="1.0"),
            "no sides": manifest(client_side=False, server_side=False),
            "bad filename": manifest(filename="../evil.dll"),
            "short sha": manifest(sha256="abc"),
            "uppercase sha": manifest(sha256="A" * 64),
            "bad lib": manifest(library_dependencies=[
                {"name": "x", "download_url": "https://x/y.dll",
                 "sha256": "a" * 64, "filename": "sub/y.dll"}]),
            "non-https mod": manifest(
                download_url="http://github.com/Owner/Repo/releases/download/v1/x.dll"),
            "file url lib": manifest(library_dependencies=[
                {"name": "x", "download_url": "file:///etc/passwd",
                 "sha256": "a" * 64, "filename": "y.dll"}]),
        }
        for label, m in cases.items():
            with self.subTest(label):
                self.assertTrue(mi.validate_structure(m), f"{label} should have failed")

    def test_ownership_enforced_for_mod_not_library(self):
        # mod binary must be under the id's owner/repo
        self.assertTrue(mi.validate_structure(
            manifest(download_url="https://github.com/someoneelse/thing/releases/download/v1/x.dll")))
        # a library may point anywhere (third-party, unowned), no ownership rule
        self.assertEqual(mi.validate_structure(manifest(library_dependencies=[
            {"name": "ExampleLib", "download_url": "https://example.com/downloads/ExampleLib.dll",
             "sha256": "b" * 64, "filename": "ExampleLib.dll"}])), [])

    def test_parse_id(self):
        self.assertEqual(mi.parse_id("User.Repo"), ("User", "Repo"))
        self.assertEqual(mi.parse_id("User.dotted.repo.name"), ("User", "dotted.repo.name"))
        for bad in ("nodot", ".Repo", "-bad.Repo", "User./evil"):
            with self.assertRaises(mi.ValidationError):
                mi.parse_id(bad)


class FetchSafety(unittest.TestCase):
    def test_is_https_url(self):
        self.assertTrue(mi._is_https_url("https://github.com/a/b"))
        for bad in ("http://github.com/a/b", "file:///etc/passwd",
                    "ftp://x/y", "not a url", ""):
            self.assertFalse(mi._is_https_url(bad))

    def test_assert_safe_rejects_unsafe(self):
        # scheme rejects and IP-literal / localhost lookups all resolve without
        # any external network, so this stays offline.
        for bad in ("http://example.com/x", "file:///etc/passwd", "ftp://x/y",
                    "https://127.0.0.1/x", "https://169.254.169.254/x",
                    "https://[::1]/x", "https://10.0.0.5/x", "https://localhost/x"):
            with self.subTest(bad):
                with self.assertRaises(mi.ValidationError):
                    mi._assert_safe_to_fetch(bad)

    def test_assert_safe_allows_public_host(self):
        saved = mi.socket.getaddrinfo
        mi.socket.getaddrinfo = lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
        try:
            mi._assert_safe_to_fetch("https://example.com/x")   # must not raise
        finally:
            mi.socket.getaddrinfo = saved


class Build(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="modindex_repo_")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.root, ignore_errors=True))

    def _submit(self, m):
        path = os.path.join(self.root, "submissions", m["id"], f'{m["version"]}.json')
        mi._write_json(path, m)

    def _build(self, ingest=True, prune=True):
        args = argparse.Namespace(repo=self.root, ingest=ingest, prune=prune)
        return mi.cmd_build(args)

    def _read(self, *parts):
        with open(os.path.join(self.root, *parts), encoding="utf-8") as f:
            return json.load(f)

    def test_ingest_generates_manifests_pointers_and_index(self):
        self._submit(manifest("Owner.Repo", "1.0.0"))
        self._build()
        base = os.path.join("manifests", "Owner", "Repo")
        self.assertTrue(os.path.isfile(os.path.join(self.root, base, "1.0.0.json")))
        self.assertEqual(self._read(base, "latest.json")["version"], "1.0.0")
        self.assertEqual(self._read(base, "latest.1.json")["version"], "1.0.0")
        # repository.json entry is a slim summary: versions list, no metrics,
        # and none of the install-critical data (that lives in the manifest).
        entry = self._read("repository.json")["mods"]["Owner.Repo"]["1"]
        self.assertEqual(entry["versions"], ["1.0.0"])
        self.assertEqual(entry["name"], "Repo")
        for absent in ("stars", "downloads", "download_url", "sha256",
                       "dependencies", "library_dependencies", "version"):
            self.assertNotIn(absent, entry)
        # the per-version manifest still has the full data
        full = self._read(base, "1.0.0.json")
        self.assertIn("download_url", full)
        self.assertIn("sha256", full)
        # submission consumed
        self.assertFalse(os.path.exists(os.path.join(self.root, "submissions", "Owner.Repo")))

    def test_highest_per_major(self):
        for v in ("1.0.0", "1.2.0", "2.0.0"):
            self._submit(manifest("Owner.Repo", v))
        self._build()
        base = os.path.join("manifests", "Owner", "Repo")
        self.assertEqual(self._read(base, "latest.json")["version"], "2.0.0")
        self.assertEqual(self._read(base, "latest.1.json")["version"], "1.2.0")
        self.assertEqual(self._read(base, "latest.2.json")["version"], "2.0.0")
        repo = self._read("repository.json")
        self.assertEqual(set(repo["mods"]["Owner.Repo"].keys()), {"1", "2"})
        self.assertEqual(repo["mods"]["Owner.Repo"]["1"]["versions"], ["1.0.0", "1.2.0"])
        self.assertEqual(repo["mods"]["Owner.Repo"]["2"]["versions"], ["2.0.0"])

    def test_build_is_idempotent(self):
        self._submit(manifest("Owner.Repo", "1.0.0"))
        self._build()
        with open(os.path.join(self.root, "repository.json"), "rb") as f:
            first = f.read()
        self._build(ingest=True, prune=True)   # nothing left to ingest; rebuild
        with open(os.path.join(self.root, "repository.json"), "rb") as f:
            second = f.read()
        self.assertEqual(first, second)

    def test_empty_repo_writes_valid_empty_index(self):
        # a freshly published repo with no mods must still get a valid index
        self._build(ingest=True, prune=True)
        self.assertEqual(self._read("repository.json"),
                         {"index_version": 1, "mods": {}})

    def test_invalid_submission_blocks_build(self):
        self._submit(manifest("Owner.Repo", version="nope"))
        with self.assertRaises(mi.ValidationError):
            self._build()

    def test_template_is_ignored(self):
        # The reserved TEMPLATE.json holds placeholder (structurally invalid)
        # content. It must never block a build, land in the index, or fail
        # validation.
        tmpl = os.path.join(self.root, "submissions", "TEMPLATE.json")
        mi._write_json(tmpl, {"id": "YourGitHubUser.YourRepo", "version": "1.0.0"})
        self._submit(manifest("Owner.Repo", "1.0.0"))
        self._build()                                # must not raise on the template
        self.assertTrue(os.path.exists(tmpl))        # left in place, not pruned
        self.assertEqual(set(self._read("repository.json")["mods"]), {"Owner.Repo"})
        # only the template remains under submissions/; validate skips it and passes
        rc = mi.cmd_validate(argparse.Namespace(
            repo=self.root, paths=None, vt_max_malicious=None))
        self.assertEqual(rc, 0)


class FillHashes(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="modindex_fill_")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.root, ignore_errors=True))

    def test_fill_writes_hashes_from_urls(self):
        # stub the network: hash is derived from the URL so we can assert it
        saved = mi._sha256_of_url
        mi._sha256_of_url = lambda url: hashlib.sha256(url.encode()).hexdigest()
        try:
            m = manifest(sha256="PLACEHOLDER", library_dependencies=[
                {"name": "L", "download_url": "https://x/L.dll",
                 "sha256": "PLACEHOLDER", "filename": "L.dll"}])
            path = os.path.join(self.root, "submissions", m["id"], f'{m["version"]}.json')
            mi._write_json(path, m)

            rc = mi.cmd_fill(argparse.Namespace(repo=self.root, paths=[path]))
            self.assertEqual(rc, 0)

            out = json.load(open(path, encoding="utf-8"))
            self.assertEqual(out["sha256"], hashlib.sha256(m["download_url"].encode()).hexdigest())
            self.assertEqual(out["library_dependencies"][0]["sha256"],
                             hashlib.sha256(b"https://x/L.dll").hexdigest())
            # a filled manifest then passes structural validation
            self.assertEqual(mi.validate_structure(out), [])
        finally:
            mi._sha256_of_url = saved


if __name__ == "__main__":
    unittest.main(verbosity=2)
