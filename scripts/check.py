"""Checks a pull request to the store. Run from the store's main branch, with the pull request's
commit fetched: it only reads what the pull request changes, and never runs it.

    python3 scripts/check.py BASE HEAD AUTHOR

- Only listings and their pages (storepage.md, changelogs, images in img/) change, unless a
  maintainer opened it.
- A new extension's listing names the author as its owner; a listed one is changed only by the
  owner on main.
- Versions already listed don't change: they may only be removed.
- Every version's package is public, pinned to its digest, and its manifest agrees with the
  listing; signed listings' signatures verify; privileged extensions are signed.
- A listing's page files are the shapes and sizes the site builds from, and only its owner
  changes them.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

from store import Refused, check_page_file, check_version, pull_manifest, read_listing

LISTING = re.compile(r"^extensions/(?P<id>[^/]+)/listing\.yaml$")
IN_A_LISTING = re.compile(r"^extensions/(?P<id>[^/]+)/.+$")


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout


def show(revision, path):
    try:
        return git("show", f"{revision}:{path}")
    except subprocess.CalledProcessError:
        return None


def show_bytes(revision, path):
    result = subprocess.run(["git", "show", f"{revision}:{path}"], capture_output=True)
    return result.stdout if result.returncode == 0 else None


def check_page(base, head, path, directory, author, maintainer):
    before_text, after_text = show(base, f"extensions/{directory}/listing.yaml"), show(head, f"extensions/{directory}/listing.yaml")
    listing = read_listing(after_text) if after_text is not None else None
    owner = read_listing(before_text)["owner"] if before_text is not None else listing and listing["owner"]
    if owner and not maintainer and author.lower() != owner.lower():
        raise Refused(f"{directory} is owned by {owner}: only they can change its page")
    data = show_bytes(head, path)
    if data is None:
        return f"{path} is removed"
    if listing is None:
        raise Refused(f"{path} is for {directory}, which has no listing.yaml")
    return check_page_file(path, data, listing, lambda other: show_bytes(head, other) is not None)


def check_listing(base, head, path, directory, author, maintainer):
    before_text, after_text = show(base, path), show(head, path)
    before = read_listing(before_text, path) if before_text is not None else None
    if after_text is None:
        if before and not maintainer and author.lower() != before["owner"].lower():
            raise Refused(f"only {before['owner']}, its owner, can remove {before['id']}")
        return f"{before['id'] if before else directory} is removed"
    after = read_listing(after_text, path)
    if after["id"] != directory:
        raise Refused(f"{path} is for {after['id']}: it belongs in extensions/{after['id']}/")
    owner = before["owner"] if before else after["owner"]
    if not maintainer and author.lower() != owner.lower():
        if before:
            raise Refused(f"{after['id']} is owned by {owner}: only they can change it")
        raise Refused(f"a new listing names its author as owner: this one names {owner}, but {author} opened it")
    if before:
        now = {version["version"]: version for version in after["versions"]}
        for version in before["versions"]:
            changed = now.get(version["version"])
            if changed is not None and changed != version:
                raise Refused(f"version {version['version']} of {after['id']} is already listed: publish a new version instead of changing it")
    for version in after["versions"]:
        check_version(after, version, pull_manifest(version["package"]))
    return f"{after['id']} is accepted, with {len(after['versions'])} version(s)"


def main():
    base, head, author = sys.argv[1:4]
    maintainers = {line.strip().lower() for line in (show(base, "MAINTAINERS") or "").splitlines() if line.strip() and not line.startswith("#")}
    maintainer = author.lower() in maintainers
    changed = [line.split("\t")[-1] for line in git("diff", "--name-status", "--no-renames", f"{base}...{head}").splitlines()]
    report, refused = [], False
    for path in changed:
        match = LISTING.match(path)
        page = IN_A_LISTING.match(path)
        try:
            if match:
                report.append(f"✅ {check_listing(base, head, path, match['id'], author, maintainer)}")
            elif page:
                report.append(f"✅ {check_page(base, head, path, page['id'], author, maintainer)}")
            elif not maintainer:
                raise Refused(f"{path} isn't a listing: only maintainers change anything else")
            else:
                report.append(f"✅ {path}: changed by a maintainer")
        except Refused as reason:
            refused = True
            report.append(f"❌ {path}: {reason}")
    if not changed:
        report.append("Nothing changed.")
    summary = "\n".join(f"- {line}" for line in report)
    print(summary)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        Path(os.environ["GITHUB_STEP_SUMMARY"]).write_text("## Store checks\n\n" + summary + "\n")
    sys.exit(1 if refused else 0)


if __name__ == "__main__":
    main()
