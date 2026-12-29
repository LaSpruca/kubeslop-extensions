"""The store's own checks, without the network: listings, privilege and signatures."""

import subprocess
import tempfile
import unittest
from pathlib import Path

from store import Refused, check_page_file, check_version, index_entry, privileged, read_listing, verify

DIGEST = "sha256:" + "0123456789abcdef" * 4
PACKAGE = f"ghcr.io/example/hello@{DIGEST}"

LISTING = f"""
id: io.github.example.hello
name: Hello
owner: example
keywords: [demo]
detect:
  - kind: {{ group: example.com, plural: hellos }}
versions:
  - version: 1.0.0
    package: {PACKAGE}
"""


def rule(groups, resources, verbs):
    return {"apiGroups": groups, "resources": resources, "verbs": verbs}


def manifest(rules, owner="example", secrets=False):
    return {
        "id": "io.github.example.hello",
        "name": "Hello",
        "version": "1.0.0",
        "owner": owner,
        "permissions": {"kubernetes": rules, "secrets": secrets},
    }


class Listings(unittest.TestCase):
    def test_a_good_listing_is_read(self):
        listing = read_listing(LISTING)
        self.assertEqual(listing["id"], "io.github.example.hello")

    def test_bad_listings_say_why(self):
        for change, reason in [
            (("id: io.github.example.hello", "id: Hello"), "isn't an id"),
            (("version: 1.0.0", "version: 1.0"), "isn't a version"),
            ((f"package: {PACKAGE}", "package: ghcr.io/example/hello:latest"), "pinned to its digest"),
            (("keywords: [demo]", "keywords: [demo]\nsurprise: true"), "doesn't know"),
        ]:
            with self.assertRaisesRegex(Refused, reason):
                read_listing(LISTING.replace(*change))


class Privilege(unittest.TestCase):
    """The same cases as kubeslop's own, so the store and kubeslop agree."""

    def test_privileged_extensions_are_told_apart(self):
        self.assertFalse(privileged({"kubernetes": [rule(["*"], ["*"], ["get", "list", "watch"])]}))
        self.assertTrue(privileged({"kubernetes": [rule(["*"], ["*"], ["patch"])]}))
        self.assertTrue(privileged({"kubernetes": [rule(["apps"], ["deployments"], ["*"])]}))
        self.assertTrue(privileged({"kubernetes": [rule(["rbac.authorization.k8s.io"], ["rolebindings"], ["create"])]}))
        self.assertTrue(privileged({"kubernetes": [rule([""], ["pods/exec"], ["create"])]}))
        self.assertTrue(privileged({"kubernetes": [rule([""], ["users"], ["impersonate"])]}))
        self.assertFalse(privileged({"kubernetes": [rule(["argoproj.io"], ["applications"], ["get", "patch"])]}))
        self.assertTrue(privileged({"kubernetes": [], "secrets": True}))
        # Reaching hosts is said at install; signing requests as somebody needs a signature.
        self.assertFalse(privileged({"http": ["monitoring.googleapis.com"]}))
        self.assertTrue(privileged({"http": ["monitoring.googleapis.com"], "credentials": ["google"]}))
        # Deciding who is signed in to a server decides whom it acts as.
        self.assertTrue(privileged({"authenticate": True, "http": ["*.cloudflareaccess.com"]}))
        self.assertFalse(privileged({"authenticate": False}))
        # Listing pods' exec subresource only names it, as kubeslop judges it.
        self.assertFalse(privileged({"kubernetes": [rule([""], ["pods/exec"], ["list"])]}))


class Signatures(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.key = Path(self.directory.name, "key")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.key], check=True, stdin=subprocess.DEVNULL)
        self.public = self.key.with_suffix(".pub").read_text().strip()

    def tearDown(self):
        self.directory.cleanup()

    def sign(self, message, namespace="kubeslop-extension"):
        file = Path(self.directory.name, "message")
        file.write_bytes(message)
        Path(str(file) + ".sig").unlink(missing_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-n", namespace, "-f", self.key, file], check=True, stdin=subprocess.DEVNULL)
        return Path(str(file) + ".sig").read_text()

    def test_signatures_verify_only_for_what_was_signed(self):
        signature = self.sign(DIGEST.encode())
        verify(self.public, "example", "kubeslop-extension", DIGEST.encode(), signature)
        with self.assertRaises(Refused):
            verify(self.public, "example", "kubeslop-extension", b"sha256:other", signature)
        with self.assertRaises(Refused):
            verify(self.public, "example", "kubeslop-store", DIGEST.encode(), signature)

    def test_versions_agree_with_their_listing(self):
        listing = read_listing(LISTING + f"publicKey: {self.public}\n")
        version = dict(listing["versions"][0], signature=self.sign(DIGEST.encode()))
        check_version(listing, version, manifest([rule([""], ["pods"], ["*"])]))
        with self.assertRaisesRegex(Refused, "owned by"):
            check_version(listing, version, manifest([], owner="someone-else"))
        with self.assertRaisesRegex(Refused, "no signature"):
            check_version(listing, listing["versions"][0], manifest([]))

    def test_privileged_extensions_must_be_signed(self):
        listing = read_listing(LISTING)
        check_version(listing, listing["versions"][0], manifest([rule([""], ["pods"], ["get"])]))
        with self.assertRaisesRegex(Refused, "privileged"):
            check_version(listing, listing["versions"][0], manifest([rule([""], ["pods"], ["*"])]))


class Index(unittest.TestCase):
    def test_entries_carry_their_manifests(self):
        listing = read_listing(LISTING)
        entry = index_entry(listing, {"1.0.0": manifest([])})
        self.assertEqual(entry["versions"][0]["manifest"]["id"], "io.github.example.hello")
        self.assertEqual(entry["detect"], [{"kind": {"group": "example.com", "plural": "hellos"}}])
        self.assertNotIn("publicKey", entry)


class Pages(unittest.TestCase):
    FOLDER = "extensions/io.github.example.hello"
    PNG = b"\x89PNG\r\n\x1a\n" + bytes(64)

    def check(self, name, data, exists=lambda path: path.endswith("/img/shot.png")):
        return check_page_file(f"{self.FOLDER}/{name}", data, read_listing(LISTING), exists)

    def test_pages_changelogs_and_images_are_accepted(self):
        self.check("storepage.md", b"---\nscreenshots:\n  - {src: ./img/shot.png, alt: The tab}\n---\n# Hello\n")
        self.check("storepage.md", b"No front matter at all.\n")
        self.check("changelog.v1.0.0.md", b"---\ndate: 2026-12-29\n---\n- First.\n")
        self.check("img/shot.png", self.PNG)
        self.check("img/shot.webp", b"RIFF\0\0\0\0WEBPVP8 ")

    def test_what_the_site_cant_build_from_is_refused(self):
        for name, data, reason in [
            ("index.html", b"<script>", "isn't something"),
            ("img/logo.svg", b"<svg/>", "isn't something"),
            ("img/shot.png", b"GIF89a", "isn't the png"),
            ("img/shot.png", self.PNG + bytes(3 * 1024 * 1024), "at most"),
            ("changelog.v2.0.0.md", b"- Later.", "doesn't list"),
            ("changelog.v1.0.0.md", b"---\ndate: yesterday\n---\n", "2026-12-31"),
            ("storepage.md", b"---\nlayout: evil\n---\n", "doesn't know"),
            ("storepage.md", b"---\nicon: ../../other/img/a.png\n---\n", "img/ folder"),
            ("storepage.md", b"---\nscreenshots:\n  - {src: ./img/missing.png, alt: Gone}\n---\n", "img/ folder"),
            ("storepage.md", b"---\nscreenshots:\n  - ./img/shot.png\n---\n", "src and alt"),
            ("storepage.md", b"\xff\xfe", "UTF-8"),
        ]:
            with self.subTest(name=name, reason=reason), self.assertRaisesRegex(Refused, reason):
                self.check(name, data)


if __name__ == "__main__":
    unittest.main()
