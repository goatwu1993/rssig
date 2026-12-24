# CLI host limits (LIMIT-T003)

The numbered rules, with their cases and sources, are the [`LIMIT-` index](limit.md) (LIMIT-005, LIMIT-006, LIMIT-007); this page describes the host limits.

`verify` and `parse` bound host reads before handing bytes to format parsers.
The verification core keeps its separate [aggregate work budgets](verification-budgets.md).

| Resource | Default and hard ceiling | Lowering the limit |
| --- | --- | --- |
| Input bytes per file | 128 MiB | `--max-input-bytes N` |
| Input bytes per batch | 512 MiB | `--max-total-input-bytes N` |
| Compact JSON per successful file result | 8 MiB | `--max-report-bytes N` |
| Retained successful-result JSON per batch | 32 MiB | `--max-total-report-bytes N` |
| Input paths | 128 | Fixed |
| Each path | 4,096 native path bytes | Fixed |
| Each root/CRL source file | 8 MiB | Fixed |
| Root/CRL source files combined | 32 MiB, at most 64 paths | Fixed |
| Loaded trust artifacts | 32 MiB DER, at most 4,096 roots and 64 CRLs | Fixed |
| Each failure result | 64 KiB compact JSON, plus, for an input path that is not UTF-8, the bytes that name it | Fixed diagnostic reserve; such a name is bounded by the 4096-byte path limit instead |

Input past the per-file limit is `input_bytes` at `input` when the file is
read, before format detection runs, also when it matches no supported format.
The limit's ceiling, 128 MiB, is the engine's container reservation (four
times the input's length against the 512 MiB `decoded_bytes` budget), so the
reservation itself never refuses CLI input; input at the ceiling leaves no
`decoded_bytes` for later charges, which can then end in
`resource_limit_exceeded` (LIMIT-T014,
[verification budgets](verification-budgets.md#format-detection)).

The two report limits bound a successful file's result as it is written: the
answer (`policy`, `signatures`, `warnings`, and `rdp`, `appx` and
`crl_retrieval` where the file has them) with `file`, `file_hex` and `ok`,
and with what `--include` adds. Without `--include` an answer holds no
certificate and no CRL and has a bound of its own: outside `rdp`, `appx`,
`crl_retrieval`, a signature's `digests.page_hashes` and each failed
signature's `error`, its compact JSON takes
at most 1 KiB, 1 KiB for each signature and 8 KiB for each certificate it
names (`signer`, `timestamp.signer` and each element of a `path`). So it
grows neither with the size of a certificate, nor with the number of
certificates a signature carries, nor with the CRLs of the store. What can
take a result without `--include` toward the 8 MiB of one file is what the
file's own structure adds (`rdp`, `appx`, `page_hashes`), what a retrieval reports and the
errors of signatures that `--signatures any` sets aside
([verification budgets](verification-budgets.md),
[LIMIT-007](limit.md#limit-007-a-result-is-kept-only-within-the-report-limits)).

What `--include` adds, `certificates` and `crls`, each entry a `sha256` and
a `pem` (CLI rule `include`, [cli.md](cli.md#candidate-rules)), are
members of the result and count toward both report limits. PEM is four
thirds of the DER and a line feed for each 64 characters, so beside CRLs of
more than about 6 MiB in all, `--include crls` takes every result past the
8 MiB of one file, and the file is refused as `report_bytes` (arithmetic;
the case `cli-include-certificates-can-take-a-result-past-a-report-limit`
pins the refusal at a lowered limit, and CRL-T142 tracks what a caller with
such CRLs is given). With `--include crls` each file's result holds the PEM
of every CRL the store held, and each counts it toward the 32 MiB of the
batch: the results of a command of 128 files pass that beside CRLs of about
190 KB in all, less what each result holds besides. A file whose result does
not fit what is left is then refused as `total_report_bytes` and spends none
of it, so a later file with a smaller result is still accepted (LIMIT-007;
arithmetic; `each_files_result_holds_the_stores_crls_toward_the_total_limit`
in `tests/cli/include.rs` pins a refusal at a lowered limit). A result is
measured after the option is applied. A refused file's result is the limit's
`error` alone, with `file`, `file_hex` and `ok`: it has no `policy`, no
`signatures`, no `warnings` and no PEM, as no verification's answer stands
beside a limit's error.

The four options accept positive decimal byte counts up to their hard ceilings.
A count/path/option violation is a configuration error: plain stderr, exit 2,
and no JSON on stdout. Root/CRL loading failures use the same configuration
contract. Input-read and report-limit failures are per-file JSON failures (exit 1).
The [root/CRL loading rules](trust-loading.md) reject malformed bundles and
partial native enumeration atomically and deduplicates exact DER artifacts.

On macOS/Linux, files open with `O_NONBLOCK`; the opened descriptor must identify
a regular file before any read. This rejects directories, devices, sockets, and
FIFOs without waiting for FIFO writers. Symlinks resolving to regular files are
accepted. Checking the opened descriptor prevents a path replacement between
an earlier metadata check and open from bypassing the type check. The optional
CLI-only `libc` dependency supplies the platform flag constant; no libc function
or native cryptographic operation is called here. The one libc function rssig
calls is `fcntl`, in the binary's startup probe of stdout (`src/startup.rs`,
CLI-T019).

Reads use an 8 KiB scratch buffer and stop at the remaining allowance. A one-byte
probe distinguishes exact EOF from excess data. File length metadata never
controls the allocation or replaces the streaming check, so growth after open
cannot bypass the cap. The probe is additional bounded overhead: at most one byte
per attempted file. Successful reads consume their actual payload bytes. An I/O
failure conservatively consumes the complete reservation for that attempt,
because its partial contents are discarded. Later files receive their own ordered
outcomes even if the batch allowance is exhausted. Truncation produces the actual
bytes read, which the normal format verifier must accept or reject.

Root and CRL source reads share an allowance before decoding. Loaded-artifact
count and DER byte limits are checked after native root enumeration and after
each explicit load. Native enumeration returns an OS-owned collection through
`rustls-native-certs`; these checks bound what the CLI accepts, not the platform
adapter's internal transient allocations. No CRL/AIA downloading is introduced.

Before retaining a successful result, a bounded counting writer serializes it
without allocating an encoded JSON buffer. Only admitted results are converted
to JSON values. Each failure has a separate 64 KiB reserve, grown by the bytes that
name an input whose path is not UTF-8 ([CLI candidate rule
`input-names`](cli.md#candidate-rules)), so a small or exhausted
success budget cannot prevent reporting a failure. The reserve bounds a
rejected file's whole result: its `error`, and the `policy`, `signatures`
and `warnings` its verification answered, a failed signature's own `error`
among them; `--include` adds nothing to it. Oversized failure evidence is
replaced with a resource-limit error (`failure_report_bytes`) preserving
`original_code` and `original_stage`, and the result then has that `error`
alone: what the verification answered goes with the error it stood beside
(`failure_evidence_is_bounded_too` and
`a_rejected_file_is_written_with_what_its_verification_answered` in
`src/cli/batch/tests.rs`). At most 128 such failure results plus one copied root problem
can be retained. The complete command is still emitted as exactly one JSON
document, and first-failure/ordered-result semantics are preserved.

Limits measure compact serialized result bytes; pretty-print whitespace, the
command envelope, JSON object overhead and transient domain objects are not
included in that byte counter. Input/parser/verification limits bound transient
work independently. This is a bound on input and retained report growth, not an
exact peak-RSS guarantee or a wall-clock deadline. The final JSON conversion may
briefly hold both bounded result collections. The command keeps the answer
of each file and drops the verification and its objects before the next
file is read. Library callers supplying byte slices retain ownership of
their own input and of the result they are returned, which no host limit
bounds ([what a verification holds](verification-budgets.md#what-a-verification-holds-and-takes)).

Per-file exhaustion uses `resource_limit_exceeded` at stage `input`, with
`resource`, `limit`, `used`, and `requested` details. Resource names are
`input_bytes`, `total_input_bytes`, `report_bytes`, `total_report_bytes`, and
`failure_report_bytes`. For report counting, `used` is the successfully counted
prefix (including prior reports for the batch limit), and `requested` is the
next rejected serialization chunk. A result for an input path that is not
UTF-8 carries a `file_hex` member ([CLI candidate rule
`input-names`](cli.md#candidate-rules)), which is counted like any other
member: a refusal before it is written leaves it out of `used`. The failure
is not a partial success verdict.

Portable cases reuse committed valid fixtures, with lowered limits for the
limits an option lowers and repeated paths for the fixed ones; the failure
reserve has its own fixture, whose failure evidence is over 64 KiB at the
default limits. The cases and named tests of each limit, and why a limit
has no case, are in [LIMIT-006](limit.md#limit-006-a-command-names-at-most-128-files-and-loads-a-bounded-store)
and [LIMIT-007](limit.md#limit-007-a-result-is-kept-only-within-the-report-limits).
Named CLI tests cover ordered batch failures, report limits, the loaded store
and configuration errors. Host-specific tests use a disposable sparse
oversized root file and reject directories and `/dev/zero`. Stream unit tests
cover exact EOF, excess data, short reads, and continued growth independently
of filesystem metadata. A unit test bounds oversized error evidence with an
injected failure.
