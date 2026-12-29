"""What the store's checks and its index share: reading listings, pulling the manifests of
packages from their registries, checking signatures, and telling privileged extensions apart.

Nothing here runs code from a listing or a package. Packages are only read: their manifest layer,
by digest, with every byte checked against it.
"""

import hashlib
import json
import re
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

ID = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
VERSION = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$")
OWNER = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,38})$")
PACKAGE = re.compile(r"^(?P<registry>[a-z0-9.-]+(:\d+)?)/(?P<repository>[a-z0-9._/-]+)@(?P<digest>sha256:[0-9a-f]{64})$")

COMPONENT_MEDIA_TYPE = "application/vnd.kubeslop.extension.component.v1+wasm"
MANIFEST_MEDIA_TYPE = "application/vnd.kubeslop.extension.manifest.v1+yaml"
STORE_NAMESPACE = "kubeslop-store"
PACKAGE_NAMESPACE = "kubeslop-extension"

READING = {"get", "list", "watch"}
REACHING = {"exec", "attach", "portforward", "proxy", "token"}
LISTING_FIELDS = {"id", "name", "owner", "description", "homepage", "keywords", "detect", "publicKey", "versions"}
VERSION_FIELDS = {"version", "package", "signature"}


class Refused(Exception):
    """Why a listing can't be accepted, in words for whoever opened the pull request."""


def read_listing(text, path="listing.yaml"):
    try:
        listing = yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise Refused(f"{path} isn't YAML: {error}")
    if not isinstance(listing, dict):
        raise Refused(f"{path} should be a map")
    unknown = set(listing) - LISTING_FIELDS
    if unknown:
        raise Refused(f"{path} has fields the store doesn't know: {', '.join(sorted(unknown))}")
    for field in ("id", "name", "owner", "versions"):
        if field not in listing:
            raise Refused(f"{path} needs {field}")
    if not isinstance(listing["id"], str) or not ID.match(listing["id"]):
        raise Refused(f"{listing['id']!r} isn't an id: write it as reverse DNS, such as nz.example.hello")
    if not isinstance(listing["owner"], str) or not OWNER.match(listing["owner"]):
        raise Refused(f"{listing['owner']!r} isn't a GitHub account")
    for field in ("name", "description", "homepage", "publicKey"):
        if field in listing and not isinstance(listing[field], str):
            raise Refused(f"{field} should be text")
    if not isinstance(listing.get("keywords", []), list) or not all(isinstance(k, str) for k in listing.get("keywords", [])):
        raise Refused("keywords should be a list of words")
    for rule in listing.get("detect", []):
        kind = rule.get("kind") if isinstance(rule, dict) else None
        if set(rule) != {"kind"} or not isinstance(kind, dict) or set(kind) != {"group", "plural"}:
            raise Refused("each detect rule is `kind: {group, plural}`")
    versions = listing["versions"]
    if not isinstance(versions, list) or not versions:
        raise Refused("versions should list at least one version, newest first")
    seen = set()
    for version in versions:
        if not isinstance(version, dict) or set(version) - VERSION_FIELDS or not {"version", "package"} <= set(version):
            raise Refused("each version has version, package, and when signed, signature")
        if not isinstance(version["version"], str) or not VERSION.match(version["version"]):
            raise Refused(f"{version['version']!r} isn't a version such as 1.2.3: quote it if YAML read it as a number")
        if version["version"] in seen:
            raise Refused(f"version {version['version']} is listed twice")
        seen.add(version["version"])
        if not isinstance(version["package"], str) or not PACKAGE.match(version["package"]):
            raise Refused(f"{version['package']!r} isn't a package pinned to its digest, as registry/name@sha256:…")
    return listing


def privileged(permissions):
    """The same as kubeslop's Permissions::privileged."""
    # Acting with somebody's credentials outside the cluster is as much as reading Secrets, and
    # deciding who is signed in to a server decides whom it acts as.
    if permissions.get("secrets") or permissions.get("credentials") or permissions.get("authenticate"):
        return True
    for rule in permissions.get("kubernetes", []):
        verbs = rule.get("verbs", [])
        resources = rule.get("resources", [])
        groups = rule.get("apiGroups", [])
        writes = any(verb not in READING for verb in verbs)
        rbac = any(group in ("*", "rbac.authorization.k8s.io") for group in groups)
        reaching = any("/" in r and r.split("/", 1)[1] in REACHING for r in resources)
        if (
            "*" in verbs
            or any(verb in ("impersonate", "escalate", "bind") for verb in verbs)
            or (writes and ("*" in resources or rbac))
            or (reaching and any(verb not in ("list", "watch") for verb in verbs))
        ):
            return True
    return False


def _get(url, headers=None):
    request = urllib.request.Request(url, headers={"User-Agent": "kubeslop-extensions", **(headers or {})})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def _token(challenge, repository):
    fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    if "realm" not in fields:
        raise Refused("the registry wants a sign-in the store can't give: is the package public?")
    query = {"scope": fields.get("scope", f"repository:{repository}:pull")}
    if "service" in fields:
        query["service"] = fields["service"]
    answer = json.loads(_get(fields["realm"] + "?" + urllib.parse.urlencode(query)))
    return answer.get("token") or answer.get("access_token")


def pull_manifest(package):
    """The kubeslop-extension.yaml inside a package, read from its registry by digest."""
    match = PACKAGE.match(package)
    if not match:
        raise Refused(f"{package!r} isn't a package pinned to its digest")
    registry, repository, digest = match["registry"], match["repository"], match["digest"]
    base = f"https://{registry}/v2/{repository}"
    headers = {"Accept": "application/vnd.oci.image.manifest.v1+json"}
    try:
        body = _get(f"{base}/manifests/{digest}", headers)
    except urllib.error.HTTPError as error:
        if error.code != 401:
            raise Refused(f"{registry} answered {error.code} for {package}")
        headers["Authorization"] = "Bearer " + _token(error.headers.get("WWW-Authenticate", ""), repository)
        try:
            body = _get(f"{base}/manifests/{digest}", headers)
        except urllib.error.HTTPError as again:
            raise Refused(f"{registry} answered {again.code} for {package}: is it public?")
    if "sha256:" + hashlib.sha256(body).hexdigest() != digest:
        raise Refused(f"{package} isn't what its digest says")
    layers = json.loads(body).get("layers", [])
    types = [layer.get("mediaType") for layer in layers]
    if types.count(COMPONENT_MEDIA_TYPE) != 1 or types.count(MANIFEST_MEDIA_TYPE) != 1:
        raise Refused(f"{package} needs exactly one component layer and one manifest layer")
    layer = next(layer for layer in layers if layer["mediaType"] == MANIFEST_MEDIA_TYPE)
    del headers["Accept"]
    blob = _get(f"{base}/blobs/{layer['digest']}", headers)
    if "sha256:" + hashlib.sha256(blob).hexdigest() != layer["digest"]:
        raise Refused(f"the manifest of {package} isn't what its digest says")
    try:
        manifest = yaml.safe_load(blob)
    except yaml.YAMLError as error:
        raise Refused(f"the manifest of {package} isn't YAML: {error}")
    if not isinstance(manifest, dict):
        raise Refused(f"the manifest of {package} should be a map")
    return manifest


def digest_of(package):
    return PACKAGE.match(package)["digest"]


def verify(public_key, principal, namespace, message, signature):
    """Checks an SSH signature with ssh-keygen. Raises Refused when it doesn't match."""
    with tempfile.TemporaryDirectory() as directory:
        signers = Path(directory, "signers")
        signers.write_text(f"{principal} namespaces=\"{namespace}\" {public_key.strip()}\n")
        signature_file = Path(directory, "signature")
        signature_file.write_text(signature.strip() + "\n")
        result = subprocess.run(
            ["ssh-keygen", "-Y", "verify", "-f", signers, "-I", principal, "-n", namespace, "-s", signature_file],
            input=message,
            capture_output=True,
        )
        if result.returncode != 0:
            raise Refused(f"the signature doesn't match the key: {result.stderr.decode().strip()}")


def check_version(listing, version, manifest):
    """What has to hold between a listing, one of its versions, and that version's manifest."""
    label = f"{listing['id']} {version['version']}"
    for field, expected in (("id", listing["id"]), ("version", version["version"])):
        if manifest.get(field) != expected:
            raise Refused(f"the package of {label} says its {field} is {manifest.get(field)!r}")
    if str(manifest.get("owner", "")).lower() != listing["owner"].lower():
        raise Refused(f"the package of {label} says it is owned by {manifest.get('owner')!r}, not {listing['owner']}")
    key = listing.get("publicKey")
    signature = version.get("signature")
    if key and not signature:
        raise Refused(f"{label} has no signature, though the listing has a public key")
    if key:
        verify(key, listing["owner"], PACKAGE_NAMESPACE, digest_of(version["package"]).encode(), signature)
    if privileged(manifest.get("permissions", {})) and not key:
        raise Refused(f"{label} is privileged, so its packages have to be signed: add publicKey and signatures")


def index_entry(listing, manifests):
    """A listing as kubeslop reads it from the index, each version with its manifest."""
    entry = {
        "id": listing["id"],
        "name": listing["name"],
        "owner": listing["owner"],
        "description": listing.get("description", ""),
        "homepage": listing.get("homepage", ""),
        "keywords": listing.get("keywords", []),
        "detect": listing.get("detect", []),
        "versions": [],
    }
    if listing.get("publicKey"):
        entry["publicKey"] = listing["publicKey"].strip()
    for version in listing["versions"]:
        item = {"version": version["version"], "package": version["package"], "manifest": manifests[version["version"]]}
        if version.get("signature"):
            item["signature"] = version["signature"].strip() + "\n"
        entry["versions"].append(item)
    return entry
