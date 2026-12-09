# POLICY-T011 feat: Add presets that bundle the legacy options for signatures of an era

Task detail for **POLICY-T011** in [TODO.md](../../TODO.md), which keeps the
ID, title and checkbox.

## The owner's rule of thumb

Stated by the owner on 2026-12-09 in the Claude conversation ("ROT"), while deciding
CMS-T006: a Windows file signed today needs no option to verify; a legacy
signed file needs every option its legacy features require, named one by one,
until presets such as `--preset legacy` or `--preset 2010` bundle them. The
rule of thumb is recorded in [Defaults and legacy options](../policy.md#defaults-and-legacy-options).

## What to design

- **Eras.** Which presets exist, and what each enables. Today's legacy options
  are `--allow-sha1` and `--allow-countersignature-content-type` for a legacy
  Authenticode countersignature that carries contentType id-data. An era preset names the
  signing practice it covers (for example Microsoft's SHA-1 and pre-RFC 3161
  timestamp era) and the evidence for it.
- **Reporting.** The JSON result names the preset and every option it set, as
  the existing options are reflected, so a consumer sees exactly what was
  relaxed.
- **Combination.** How a preset combines with explicit options and with
  strict options such as `--require-critical-tsa-eku`, and whether a preset
  can only relax, never tighten, or both.
- **Library.** The same presets as `VerifyOptions` constructors, so the CLI
  and the library agree.
- **Stability.** A preset's meaning is a contract: adding a legacy option to
  an existing preset makes it accept more, which is an ask-first change.

This is a feature that changes no default; each preset's contents are put to
the owner before they are implemented.
