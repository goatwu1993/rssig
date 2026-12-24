# LIMIT-T063 test: Count what an answer asked for certificates and CRLs allocates, which peak resident memory hides

Task detail for **LIMIT-T063** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox.

- The bound: what an answer asked for its certificates and CRLs
  (`Verification::answer` with an `Include` of both) holds more
  ([verification-budgets.md](../verification-budgets.md), the CLI-T021
  paragraph).
- Pinned today: the room of each PEM
  (`what_a_result_gains_when_asked_is_seven_fifths_of_what_it_writes`,
  `a_pem_block_is_written_in_exactly_its_room`), and that a CRL's octets are
  the store's own (`a_result_holds_the_octets_of_its_stores_crls_and_no_copy`),
  all in `engine/src/tests/held_memory.rs`.
- Not pinned: `held_memory_figures` reads a process's peak, which a
  verification usually sets, so a second copy made while one is written, or
  a copy of a token's certificates when a result takes them
  (`engine/src/verify/timestamp.rs`), would pass.
- To count: the peak and what is kept, a growing reallocation as its old and
  new room together, for an answer made once and again, with each `Include`,
  and for a bundle's members listed in the bundle's answer.
- In the way: counting allocations needs a global allocator of the test's
  own, which the workspace's `unsafe_code = "forbid"` refuses. Find a way
  within it (a test binary of its own, with the exception
  `tests/repository/unsafe_scope.rs` would have to name) or another check.
