# DOC-T023 test: Confirm against GitHub's rendering the link check's assumptions that no offline source settles

Task detail for **DOC-T023** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. From the review of PR #263 (DOC-T018).

[The Markdown link check](../testing.md#repository-checks)
(`tests/repository/links.rs`) judges each link and fragment by GitHub's
documented and remembered rules. These points rest on neither a Microsoft
document nor a reference implementation, and the session that wrote the check
could not render a page on GitHub (the REST `markdown` endpoint is refused
there), so each is the check's choice, not a measured fact. Where the check is
stricter than GitHub it fails a link that opens, loudly; where it is looser, it
passes one that does not.

Render a scratch Markdown page on GitHub (a branch or a gist the owner
approves; nothing in the repository), read the ids and links GitHub produces,
and for each point either pin the result with a unit test in `links.rs` or
change the rule and its [docs/testing.md](../testing.md) row:

1. **A fragment on a directory** (`docs/#section`, `./#install`): the check
   rejects it. GitHub shows a directory's README below the listing, so the
   README's ids may work there.
2. **Raw HTML ids:** the check reads the `id` and `name` of `<a>` only. Does
   GitHub keep an `id` on other tags, and does it give a raw `<h2>` an id?
3. **Heading shapes whose slug is unconfirmed:** a setext heading over two
   lines (the check drops the line break: `Foo\nbar` is `foobar`), a footnote
   reference in a heading (`# A [^1]`), and a character that is alphabetic but
   in no letter or number category (`Ⓐ`, a circled letter), which the check
   keeps; an emoji shortcode in a heading (`# A :rocket: b`, which GitHub
   renders as an emoji; the check slugs the words); and a combining mark
   outside the listed blocks (the check drops it, so a link spelled the way
   the check computes it passes where GitHub's id keeps the mark), and a
   decimal digit of another script (GitHub keeps it, the check drops it: a link
   to such a heading is reported, and one spelled the check's way passes).
   Also where the two sources the check cites differ: html-pipeline
   lowercases ASCII only (`ÉCOLE`), github-slugger all of Unicode (the check
   follows it), and for `Foo`, `Foo`, `Foo 1` html-pipeline's counter gives
   `foo-1` twice where github-slugger gives `foo-1-1` (the check follows it).
4. **Case:** the check compares a fragment exactly. Does GitHub match an id
   case-insensitively?
5. **A backslash in a link target** (`docs\x.md`): the check reads it as a
   file name with a backslash and reports it missing. The WHATWG URL parser
   reads `\` as `/` in a path, which would apply to a raw HTML `href`;
   cmark-gfm percent-encodes it in a Markdown destination (from memory); what
   GitHub's rendering makes of either is unconfirmed.
6. **A line anchor that runs backwards** (`#L5-L3`): the check reports it.
7. **Which files GitHub renders as Markdown:** the check's list of other
   extensions (`OTHER_MARKDOWN`) follows github/markup from memory; `.scd`
   (shared with SuperCollider) and the file name `contents.lr` are left out.
8. **A tracked symbolic link** to a directory or a missing file is a file to
   the check in git mode; GitHub shows it as a link, not its target.
