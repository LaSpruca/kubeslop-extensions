# kubeslop extensions

The extensions [kubeslop](https://github.com/LaSpruca/kubeslop) can install. Browse them on
kubeslop's **Extensions** page, or at <https://laspruca.github.io/kubeslop-extensions/>.

This store is a static site with no server. Every listing is a file in `extensions/`, added by
pull request and checked by CI. When `main` changes, and weekly, a workflow builds `index.json`
from the listings, signs it with the store's key, and publishes it to GitHub Pages. kubeslop
refuses an index that isn't signed with that key ([`store.pub`](store.pub)) or that has expired.

## How trust works

1. **The store signs its index.** The index pins every version of every extension to the digest
   of its package. Nobody can swap a package without the store noticing, even on the registry.
2. **Publishers sign their packages.** A listing with a `publicKey` needs a signature of each
   version's digest. kubeslop and the store both check it.
3. **Privileged extensions must be signed.** An extension is privileged when its manifest lets it
   read Secrets, sign requests outside the cluster with somebody's credentials (`credentials`),
   decide who is signed in to a kubeslop server (`authenticate`), write to every resource or to
   RBAC, act as somebody else, or reach into what runs (exec, attach, port-forward, proxy,
   tokens). The store won't list one without a signature, and kubeslop asks before installing
   one.
4. **Extensions act as whoever is looking.** kubeslop makes an extension's requests with the
   viewer's own access, and refuses any that its manifest doesn't allow. An extension can
   never do more than the person using it.

## Publishing an extension

An extension is a WebAssembly component built with the
[`kubeslop-extension`](https://github.com/LaSpruca/kubeslop/tree/main/crates/extension-sdk)
crate, packaged as an OCI artifact with its manifest, `kubeslop-extension.yaml`.

1. **Build and push the package.** For an extension in kubeslop's own repository, tag
   `extension/NAME/vX.Y.Z` and its *Publish an extension* workflow does this. Elsewhere, build
   for `wasm32-wasip2` and push it with [oras](https://oras.land):

   ```sh
   oras push ghcr.io/you/kubeslop-hello:0.1.0 \
     --artifact-type application/vnd.kubeslop.extension.v1 \
     extension.wasm:application/vnd.kubeslop.extension.component.v1+wasm \
     kubeslop-extension.yaml:application/vnd.kubeslop.extension.manifest.v1+yaml
   ```

   Make the package public. Note the digest that `oras push` prints.

2. **Sign the digest**, if you sign (required for privileged extensions):

   ```sh
   printf %s 'sha256:…' | ssh-keygen -Y sign -n kubeslop-extension -f ~/.ssh/your-key > digest.sig
   ```

3. **Open a pull request** adding `extensions/<id>/listing.yaml`. Start from
   [`template/listing.yaml`](template/listing.yaml). For a new version, add it to the top of
   `versions`.

### What the checks look for

- Only listings change, unless a [maintainer](MAINTAINERS) opened the pull request.
- A new listing names the person who opened the pull request as `owner`. After that, only the
  owner on `main` can change it.
- Ids are reverse DNS, and a listing lives in `extensions/<its id>/`.
- A listed version never changes. It can only be removed.
- Each package is public, pinned to its digest, and its manifest agrees with the listing on id,
  version and owner.
- Signatures verify against the listing's `publicKey`, and privileged extensions are signed.

## Running your own store

kubeslop reads any number of stores. To run one:

1. Fork this repository and empty `extensions/`.
2. Make a signing key: `ssh-keygen -t ed25519 -N "" -f store`. Put `store.pub` in the
   repository, and the private key in an Actions secret called `STORE_SIGNING_KEY`.
3. In the repository's Pages settings, publish from GitHub Actions.
4. Add it to kubeslop's Helm values:

   ```yaml
   extensionStores:
     - name: kubeslop
       url: https://laspruca.github.io/kubeslop-extensions/
       publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIENkrYdvw/B7mJJNY5Rtn/S7oqW+gbrJbz8SNNAT0Sz2 kubeslop-extensions store"
     - name: yours
       url: https://you.github.io/your-store/
       publicKey: "ssh-ed25519 AAAA… your store"
   ```

## Working on the store

The scripts need Python 3 with PyYAML, and `ssh-keygen`.

```sh
python3 -m unittest discover -s scripts -p 'test_*.py'
python3 scripts/build_index.py site
```
