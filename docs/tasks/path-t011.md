# PATH-T011 test: Pin how the PATH-013 callback rejection ranks against webpki's errors

Task detail for **PATH-T011** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

**Read before taking (noted 2026-12-23, by the cold-start audit of PR #367).**
What follows was written before PATH-T029: webpki is now compiled only for
tests (`engine/src/trust/webpki_path.rs`, its header), rssig's own builder is
what a user sees, and [PATH-025](../path.md#path-025-a-search-reports-its-most-specific-failure)
is the entry on which failure a search reports.
[docs/boundaries.md](../boundaries.md) still calls open how the builder's
error for an embedded certificate it cannot read ranks, and names this task
for it. The session that takes the task says in its scope which
builder each test pins, and corrects that sentence for its part.

rssig's check rejects a path through an intermediate whose extension does
not decode, and the webpki builder ranks that rejection as
`TrailingData(RevokedCertEntry)` (`MALFORMED_INTERMEDIATE` in
`engine/src/trust/webpki_path.rs`, since PATH-T027), which webpki 0.103.16
ranks 40 (`error.rs`, `rank`).
Which error webpki reports depends on that rank, and no fixture pins it:

- **Search limits.** The rank is below `MaximumPathDepthExceeded` (61), so an
  unfinished search is still reported as one (`search_limit` in
  `webpki_path.rs`, read by `path_error` as `Decisive::SearchLimit`).
  No fixture combines a path past webpki's depth limit with a malformed
  duplicate issuer, so a change of that rank would go unseen.
- **Equal rank.** webpki's own `MalformedExtensions` and `TrailingData` also
  rank 40, and webpki keeps the first error of equal rank. An embedded
  certificate that webpki itself cannot parse, ahead of the malformed issuer,
  hides PATH-013's `details.reason`; in the other order it is reported. Decide
  which is reported, and pin it in both orders.
- **Off-path candidates.** webpki raises such errors for an embedded
  certificate on no path too; rssig's builder does not
  ([PATH-044](../path.md#path-044-a-certificate-the-path-builder-cannot-read-is-blamed-only-as-a-named-issuer)).
- **Never raised by webpki.** The builder reads it back as the rejection it
  was ranked for, and a `debug_assert!` in `failure` (`webpki_path.rs`) checks
  that webpki never raises it itself while building a path; in a release
  build it would be reported as an unknown issuer. Pin with a test that
  fails if webpki starts to raise it (for example when built with webpki's
  revocation options).
