# Releasing

Releases are built by GitHub Actions on `v*` tags and attached to a GitHub
Release. `install.sh` resolves the latest release from Gitee first, then
GitHub.

## Asset contract

Each release includes:

```text
raemote-darwin-arm64.tar.gz
raemote-darwin-x86_64.tar.gz
raemote-linux-x86_64.tar.gz
raemote-linux-arm64.tar.gz
checksums.txt
```

Each tarball contains `raemote` and `raemoted` at the archive root. Asset names
omit the version so `releases/latest/download/<asset>` works.

## Steps

1. Bump the version in `raemote_cli/Cargo.toml` and commit it.
2. Tag and push:

   ```sh
   git tag v0.1.0
   git push origin v0.1.0
   ```

3. `.github/workflows/release.yml` builds the four targets, writes
   `checksums.txt`, and attaches them to the GitHub Release.
4. Sanity-check the release page: four tarballs plus `checksums.txt`.
5. The Gitee mirror runs automatically after the release workflow via
   [`sync-release-gitee.yml`](.github/workflows/sync-release-gitee.yml). It needs
   a `GITEE_TOKEN` repository secret (Gitee personal access token with the
   `projects` scope). Backfill or re-sync manually:

   ```sh
   gh workflow run sync-release-gitee.yml -f tag=v0.1.0   # -f replace=true to re-upload
   ```

   Without CI:

   ```sh
   GITEE_TOKEN=... scripts/sync-gitee.sh v0.1.0 dist
   ```

   Gitee rejects an empty release body; releases without notes get a one-line
   fallback body. Uploads take roughly 10–20 minutes.
6. Verify the one-liner on a clean machine (fresh `HOME` is enough):

   ```sh
   curl -fsSL https://github.com/raemote/raemote_cli/raw/main/install.sh | sh
   raemote status
   ```

   Test both entry points when it matters:
   `https://gitee.com/pppkin/raemote_cli/raw/main/install.sh`.
   Then re-run once (an upgrade) and, if you have a paired device, over a
   `raemote ssh` session: the installer should report `"activation":"deferred"`,
   keep the session alive, and switch versions after logout (or immediately
   with `raemote service restart`).

## Manual fallback

No CI is required:

```sh
scripts/package.sh                       # host target
scripts/package.sh x86_64-apple-darwin   # cross-build (needs rustup target add)
```

This writes `dist/raemote-<os>-<arch>.tar.gz` and `dist/checksums.txt`. Upload
those as release assets.

## Installer resolution order

1. Gitee (`pppkin/raemote_cli`) via its releases API.
2. GitHub (`raemote/raemote_cli`) via
   `releases/latest/download/<asset>`.

Override with `--source gitee|github`, `--tag <tag>`, or `--base-url <url>`.

## Pre-release checklist

- [ ] `cargo test` and `cargo clippy --all-targets` are green.
- [ ] `sh scripts/test-install-upgrade.sh` is green.
- [ ] `sh scripts/test-update-command.sh` is green.
- [ ] iOS builds and tests pass.
- [ ] Version bumped and tagged.
- [ ] Release has all four tarballs and `checksums.txt`.
- [ ] `install.sh` verified against the published release.
- [ ] The manual checklist in [`testing.md`](docs/testing.md) has been run on a real
      device.
