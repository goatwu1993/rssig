# BUILD-T009 build: Build reproducible release artifacts in CI (owner decision)

Task detail for **BUILD-T009** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From PR #147 (BUILD-T005).

The proposed job needs `contents: write`, so it is asked first
([AGENTS.md](../../AGENTS.md#ask-the-owner-first), "Ask the owner first"). 0.2.0 (BUILD-T007) shipped as a tag with source and no binaries;
whether a later release ships them is this decision. The job builds only the
targets tested at runtime ([targets](../release.md#targets)), follows
[Reproducible artifacts](../release.md#reproducible-artifacts), builds each
twice from different paths and fails if the binaries differ, and drafts a
GitHub release with the archives and `SHA256SUMS`.

Proposed workflow, a new `.github/workflows/release.yml`:

```yaml
name: Release artifacts

on:
  push:
    tags: ["v*"]

permissions:
  contents: read

jobs:
  build:
    name: Build (${{ matrix.target }})
    runs-on: ${{ matrix.os }}
    timeout-minutes: 30
    strategy:
      fail-fast: true
      matrix:
        include:
          - { os: ubuntu-latest, target: x86_64-unknown-linux-gnu }
          - { os: macos-latest, target: aarch64-apple-darwin }
    env:
      CARGO_TERM_COLOR: always
      # The release toolchain, named in the release notes.
      TOOLCHAIN: "1.97.0"
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with: { path: a }
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with: { path: b }
      - uses: dtolnay/rust-toolchain@b725eda525362e7cf34af9a7243cac1e3f01a7ec # stable
        with:
          toolchain: ${{ env.TOOLCHAIN }}
          targets: ${{ matrix.target }}
      - name: Build twice from different paths and compare
        shell: bash
        run: |
          set -eu
          for dir in a b; do
            (cd "$dir" && RUSTFLAGS="--remap-path-prefix=$PWD=/rssig --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo" \
              cargo build --release --locked --target "${{ matrix.target }}")
          done
          cmp "a/target/${{ matrix.target }}/release/rssig" "b/target/${{ matrix.target }}/release/rssig"
      - name: Archive
        shell: bash
        run: |
          set -eu
          tar=tar; command -v gtar >/dev/null && tar=gtar   # GNU tar on macOS runners
          name="rssig-${GITHUB_REF_NAME#v}-${{ matrix.target }}"
          export SOURCE_DATE_EPOCH="$(git -C a log -1 --format=%ct)"
          mkdir "$name"
          cp "a/target/${{ matrix.target }}/release/rssig" a/README.md a/LICENSE a/NOTICE "$name/"
          chmod 0755 "$name" "$name/rssig"
          chmod 0644 "$name/README.md" "$name/LICENSE" "$name/NOTICE"
          "$tar" --format=gnu --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -cf - "$name" | gzip -n > "$name.tar.gz"
          shasum -a 256 "$name.tar.gz" > "$name.tar.gz.sha256"
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4
        with:
          name: ${{ matrix.target }}
          path: rssig-*.tar.gz*
          if-no-files-found: error

  release:
    name: Draft GitHub release
    needs: build
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4
        with: { merge-multiple: true }
      - name: Checksums and draft release
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          cat rssig-*.tar.gz.sha256 > SHA256SUMS
          gh release create "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" --draft --verify-tag rssig-*.tar.gz SHA256SUMS
```

The `download-artifact` pin must be checked against that action's v4 tag
before use; the other pins are the ones `ci.yml` uses. `TOOLCHAIN` is the
release toolchain, named in the release notes.

Open in the proposal (cold-start audit of PR #404):

- It compares the two binaries alone, and
  [Reproducible artifacts](../release.md#reproducible-artifacts) the archives'
  digests too.
- Its `push: tags` trigger would never start: the tag is made with `GITHUB_TOKEN`
  (BUILD-T076), which starts no run of a push. Run it from the release-please
  workflow when that has made a release, with the tag that step's output names in
  place of `$GITHUB_REF_NAME`, and `gh release upload` in place of `gh release
  create`: the release is there already, and is no draft.
- It runs only for a release, so nothing runs it before it merges: say how it is
  tried first without drafting a release.
- An answer that releases ship no binaries has no decision entry to go to:
  record it in the [release checklist](../release.md#release-checklist), step 6.
