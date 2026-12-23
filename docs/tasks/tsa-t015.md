# TSA-T015 docs: Correct the count of signed files under `tools/wv2winrt/` in docs/tsa.md

Task detail for **TSA-T015** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. Found while recording the owner's answers of 2026-12-23.

- **The text.** The Sources of
  [TSA-003](../tsa.md) say that in Microsoft.Web.WebView2 1.0.4370.26 "27 of
  the 34 signed files under `tools/wv2winrt/`" carry timestamps from ten
  certificates whose ExtendedKeyUsage is not critical.
- **What was found.** [The test on real files](tsa-t012.md#the-test-on-real-files)
  verified 33 signed files there (35 PE files, two unsigned). A check made
  beside it ran the 33 with `--require-critical-tsa-eku`: 27 fail with
  `invalid_eku`, 5 pass and 1 fails `weak_algorithm`. So the 27 stands and the
  34 is stale. It did not count the ten certificates.
- **The work.** Count both again, and give the command in the entry. The rule
  does not change.
