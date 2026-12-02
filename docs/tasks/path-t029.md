# PATH-T029 refactor: Switch path building to rssig's builder and keep webpki as a dev-only cross-check

Task detail for **PATH-T029** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From the PR #144 review (PATH-T027).

After PATH-T027, webpki is still used outside the path seam
(`engine/src/trust/webpki_path.rs`). Each of these moves behind the builder,
is replaced by rssig's own rule, or goes, before webpki can be a
dev-dependency:

- **CRL glue** in `engine/src/trust.rs`: CRL-T083.
- **Root loading** (`engine/src/trust/loading.rs`) accepts a configured root
  only if webpki reads it as an anchor (`anchor_from_trusted_cert`).
- **Error mapping** (`engine/src/trust/error.rs`, `webpki_error`) gives
  webpki's errors their codes and messages, for paths and CRLs both.
- **RDP's usage search** (`usage_steers_the_path` in `engine/src/rdp.rs`,
  LIMIT-T007) argues from webpki 0.103.16's usage rule
  (`KeyUsage::required_if_present`) and from an anchor keeping no extension
  (`anchors_hold_no_usage`); it is argued again for rssig's builder.
