# PATH-T028 feat: Build rssig's own path builder behind the seam, checked against webpki

Task detail for **PATH-T028** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From the PR #144 review (PATH-T027).

The builder implements `PathBuilder` (`engine/src/trust/path.rs`), the seam
PATH-T027 put webpki behind (`engine/src/trust/webpki_path.rs`).

- **Ranking.** The seam's `Decisive` is the failure webpki's rank keeps
  across every candidate (`ranked` and `failure` in `webpki_path.rs`;
  webpki 0.103.16 `error.rs`, `rank`, and `verify_cert.rs`,
  `loop_while_non_fatal_error`), and `path_error` reports it unless one of
  rssig's rules replaces it. rssig's builder must rank its own failures and
  rssig's rejections the same way, or each difference the differential check
  finds is decided case by case. `webpki_ranks_rejections_against_each_other`
  pins the order of rssig's rejections that `path_error` relies on.
- **Search limits.** `Decisive::SearchLimit` covers webpki's limits that stop
  the search and its depth limit, which does not and decides only when
  nothing ranks higher.
- **Work.** `PathBuilder::SEARCH_WORK` (`trust::SEARCH_WORK`) is the
  `path_work` one search reserves; the per-verification limit is 64 of them
  (`Budget::default` in `engine/src/verify/budget.rs`). How many
  candidates one search may offer rssig's check is LIMIT-T013.
