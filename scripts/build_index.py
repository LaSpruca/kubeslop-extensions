"""Builds the store's site: index.json, which kubeslop reads once its signature verifies, and a
page for people. A version that no longer checks out is left out of the index, and said why;
the rest still publish.

    python3 scripts/build_index.py SITE_DIRECTORY
"""

import datetime
import html
import json
import sys
from pathlib import Path

from store import Refused, check_version, index_entry, pull_manifest, read_listing, privileged

# Published weekly, so an index is never used long after the store stopped vouching for it.
VALID_FOR = datetime.timedelta(days=30)


def main():
    site = Path(sys.argv[1])
    site.mkdir(parents=True, exist_ok=True)
    entries, problems = [], []
    for path in sorted(Path("extensions").glob("*/listing.yaml")):
        try:
            listing = read_listing(path.read_text(), str(path))
        except Refused as reason:
            problems.append(f"{path}: {reason}")
            continue
        manifests, versions = {}, []
        for version in listing["versions"]:
            try:
                manifest = pull_manifest(version["package"])
                check_version(listing, version, manifest)
            except Refused as reason:
                problems.append(f"{listing['id']} {version['version']}: {reason}")
                continue
            manifests[version["version"]] = manifest
            versions.append(version)
        if versions:
            entries.append(index_entry({**listing, "versions": versions}, manifests))
    expires = (datetime.datetime.now(datetime.timezone.utc) + VALID_FOR).replace(microsecond=0)
    index = {"format": 1, "expires": expires.isoformat().replace("+00:00", "Z"), "extensions": entries}
    (site / "index.json").write_text(json.dumps(index, separators=(",", ":"), sort_keys=True))
    (site / "index.html").write_text(page(entries))
    for problem in problems:
        print(f"::warning::{problem}")
    print(f"{len(entries)} extension(s) in the index, which expires at {index['expires']}")


def page(entries):
    rows = "\n".join(
        f"<li><strong>{html.escape(entry['name'])}</strong> <code>{html.escape(entry['id'])}</code> "
        f"{html.escape(entry['versions'][0]['version'])} by {html.escape(entry['owner'])}"
        f"{' · privileged' if privileged(entry['versions'][0]['manifest'].get('permissions', {})) else ''}"
        f"{' · signed' if entry.get('publicKey') else ''}<br>{html.escape(entry['description'])}</li>"
        for entry in entries
    )
    return f"""<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>kubeslop extensions</title>
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:46rem;margin:3rem auto;padding:0 1rem}}li{{margin:0 0 1rem}}code{{font-size:13px}}</style>
<h1>kubeslop extensions</h1>
<p>The extensions kubeslop can install from this store. Browse and install them from kubeslop's Extensions page;
kubeslop reads <a href="index.json">index.json</a>, signed in <a href="index.json.sig">index.json.sig</a>.
To publish one, see <a href="https://github.com/LaSpruca/kubeslop-extensions">the store's repository</a>.</p>
<ul>
{rows or '<li>None yet.</li>'}
</ul>
</html>
"""


if __name__ == "__main__":
    main()
