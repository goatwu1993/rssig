# LIMIT-T030 fix: Bound the issuers one path search tries by Bouncy Castle's 262,144 nodes

Task detail for **LIMIT-T030**.

Owner, 2026-12-16 (PR #324): option C, Bouncy Castle's 262,144 nodes in place of the 200,000 issuers; the 100 signature
checks, the 250,000 subtrees and the policy steps stay as the search's own. The same day: "ok keep backtrack for now", so
building one chain, as OpenSSL does, is no option.

## Task form

```yaml
goal: One path search stops after 262,144 issuers tried, the figure of the reference that searches as rssig does.
facts:
  - fact: "a search stops at 100 signature checks, 200,000 issuers tried and 250,000 name-constraint subtrees, webpki 0.103.16's figures"
    source: LIMIT-001
    reason: the second is the one that changes
  - fact: Bouncy Castle bounds a search by 262,144 nodes and counts no signature check
    source: "`docs/verification-budgets.md`, What the references bound"
    reason: it checks every path in full, so its node count alone lets one search check far more signatures
  - fact: "OpenSSL bounds name constraints by 2^20 for each pair of certificates"
    source: "`docs/verification-budgets.md`, What the references bound"
    reason: that bounds no search, so the 250,000 stay
  - fact: "a search's policy trees share 100,000 steps, which neither reference has"
    source: PATH-029
    reason: they bound what the node cap of a tree does not, and stay as a stated departure
  - fact: the path differential matches webpki's own stops exactly
    source: "`engine/src/trust/differential.rs`"
    reason: it must predict where webpki stops first
change:
  - "`MAX_PATH_BUILD_CALLS` in `engine/src/trust/rssig_path/mod.rs`, and its stop predicted in the differential"
  - LIMIT-001, with PATH-029's steps named as a departure
done_when:
  - a search between 200,000 and 262,144 issuers verifies, and one past the second is refused
  - "`fuzz/seed-exclude.txt` still says what the decoy fixture spends"
ask: []
waits_for: []
```
