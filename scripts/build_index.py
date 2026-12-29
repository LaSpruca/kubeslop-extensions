"""Builds what the store publishes: index.json, which kubeslop reads once its signature verifies,
and store.json, the same listings with what the web pages need, which the site in web/ is built
from. A version that no longer checks out is left out of both, and said why; the rest still publish.

    python3 scripts/build_index.py OUT_DIRECTORY
"""

import datetime
import json
import sys
from pathlib import Path

from store import Refused, check_version, index_entry, pull_manifest, read_listing, privileged

# Published weekly, so an index is never used long after the store stopped vouching for it.
VALID_FOR = datetime.timedelta(days=30)


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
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
    (out / "index.json").write_text(json.dumps(index, separators=(",", ":"), sort_keys=True))
    (out / "store.json").write_text(json.dumps([web_entry(entry) for entry in entries], indent=1, sort_keys=True))
    for problem in problems:
        print(f"::warning::{problem}")
    print(f"{len(entries)} extension(s) in the index, which expires at {index['expires']}")


def web_entry(entry):
    """An index entry with what the pages show but kubeslop works out for itself."""
    return {
        **entry,
        "versions": [
            {**version, "privileged": privileged(version["manifest"].get("permissions", {}))}
            for version in entry["versions"]
        ],
    }


if __name__ == "__main__":
    main()
