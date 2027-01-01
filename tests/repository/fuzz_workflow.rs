//! `.github/workflows/fuzz.yml` fuzzes main every six hours and longer once a
//! week, never on a push (BUILD-T043) or a pull request (BUILD-T048). No schedule
//! starts before the file is on main, and a mistake in these facts is silent
//! there: a weekly run whose `cron` line `FUZZ_SECONDS` no longer names is as
//! short as a six-hourly one, a run that a newer one cancels saves nothing, and
//! one whose target failed drops what the others found unless its later steps run
//! after a failure (BUILD-T047).
//! The Clippy run on the fuzz crate in CI's Lint job, which a pull request
//! still gets, is held here too, on Linux alone, where that job runs. `make`
//! gets no variable but `PATH`.

use std::path::Path;
use yaml_rust2::{Yaml, YamlLoader};

/// The concurrency group: the branch and the schedule.
const GROUP: &str = "fuzz-${{ github.workflow }}-${{ github.ref }}-${{ github.event.schedule }}";

/// The job's name, which `wait_for_ci` in
/// `.claude/skills/pr-maintenance/commands.md` leaves out by this text until it
/// completes. No push to a pull request starts it, but a commit can still carry
/// the check: a head pushed before BUILD-T048, a branch the workflow was started
/// on by hand, a commit of main a scheduled run took. A commit without it has
/// nothing to leave out.
const JOB: &str = "Fuzz all targets";

/// A step whose script is not compared:
/// `the_rounds_of_targets_share_270_minutes` runs it.
const DURATION_CHECK: &str = "Check the requested duration";

/// The other, whose script
/// `the_inputs_that_failed_leave_the_corpus_of_their_target` runs.
const DROP: &str = "Drop the inputs that failed";

/// Every step of the job as the file has it, but for the commit each action is
/// pinned to and the scripts of [`DURATION_CHECK`] and [`DROP`]. The crashing
/// inputs are uploaded right after the fuzzing, before a later step in which a
/// cancel would lose them. Then, unless the run is cancelled, "Add a corpus saved
/// meanwhile" runs whenever the targets were fuzzed and that upload did not fail,
/// the drop and the shrink each only when the step before it succeeded, the second
/// upload whenever the shrink ran, and the save only when both of those succeeded.
/// So nothing is saved when the shrink stops or reaches its own timeout, nor before
/// the inputs that failed, in the shrink too, are uploaded. The key and the
/// artifacts' names hold the attempt, since a second attempt can take neither
/// again.
const STEPS: &str = r"
- uses: actions/checkout
- name: Check the requested duration
  run: not compared
- name: Install nightly Rust
  uses: dtolnay/rust-toolchain
  with:
    toolchain: nightly
- name: Install cargo-fuzz
  uses: taiki-e/install-action
  with:
    tool: cargo-fuzz@0.13.2
- name: Restore the accumulated corpus
  uses: actions/cache/restore
  with:
    path: fuzz/corpus
    key: fuzz-corpus-${{ github.run_id }}-${{ github.run_attempt }}
    restore-keys: fuzz-corpus-
- name: Fuzz every target in fuzz/targets.txt
  id: fuzz
  run: make fuzz
- name: Upload crashing inputs
  id: upload
  if: failure()
  uses: actions/upload-artifact
  with:
    name: fuzz-artifacts-${{ github.run_attempt }}
    path: fuzz/artifacts/
    if-no-files-found: ignore
    retention-days: 14
- name: Add a corpus saved meanwhile
  id: meanwhile
  if: ${{ !cancelled() && steps.fuzz.outcome != 'skipped' && steps.upload.outcome != 'failure' }}
  uses: actions/cache/restore
  with:
    path: fuzz/corpus
    key: fuzz-corpus-${{ github.run_id }}-${{ github.run_attempt }}
    restore-keys: fuzz-corpus-
- name: Drop the inputs that failed
  id: drop
  if: ${{ !cancelled() && steps.meanwhile.outcome == 'success' }}
  run: not compared
- name: Minimize the corpus
  id: minimize
  if: ${{ !cancelled() && steps.drop.outcome == 'success' }}
  timeout-minutes: 60
  run: make fuzz-cmin
- name: Upload the inputs the shrink dropped
  id: dropped
  if: ${{ !cancelled() && steps.minimize.outcome != 'skipped' }}
  uses: actions/upload-artifact
  with:
    name: fuzz-artifacts-${{ github.run_attempt }}-shrink
    path: fuzz/artifacts/
    if-no-files-found: ignore
    retention-days: 14
- name: Save the corpus
  if: ${{ !cancelled() && steps.minimize.outcome == 'success' && steps.dropped.outcome == 'success' }}
  uses: actions/cache/save
  with:
    path: fuzz/corpus
    key: fuzz-corpus-${{ github.run_id }}-${{ github.run_attempt }}
";

/// The steps of [`STEPS`] that use the cache action, pinned to the commit `pin`.
pub(crate) fn cache_steps(pin: &str) -> Vec<Yaml> {
    let text = ["restore", "save"]
        .iter()
        .fold(STEPS.to_owned(), |text, part| {
            let uses = format!("uses: actions/cache/{part}");
            text.replace(&format!("{uses}\n"), &format!("{uses}@{pin}\n"))
        });
    let steps = YamlLoader::load_from_str(&text).unwrap().remove(0);
    let caches = |step: &&Yaml| {
        let uses = step["uses"].as_str();
        uses.is_some_and(|uses| uses.starts_with("actions/cache/"))
    };
    steps
        .as_vec()
        .unwrap()
        .iter()
        .filter(caches)
        .cloned()
        .collect()
}

/// The keys of a mapping, sorted; none for anything else.
fn keys(yaml: &Yaml) -> Vec<String> {
    let mut keys: Vec<String> = yaml
        .as_hash()
        .into_iter()
        .flat_map(|mapping| mapping.keys())
        .map(|key| key.as_str().map_or(format!("{key:?}"), str::to_owned))
        .collect();
    keys.sort_unstable();
    keys
}

/// Whether `text` holds `phrase` as whole words: "345-minute job" does not
/// hold "45-minute job".
fn states(text: &str, phrase: &str) -> bool {
    text.match_indices(phrase).any(|(start, _)| {
        let (before, after) = (&text[..start], &text[start + phrase.len()..]);
        !before.ends_with(char::is_alphanumeric) && !after.starts_with(char::is_alphanumeric)
    })
}

/// A field of a `cron` line, or a part of one, that is a number below
/// `limit`: digits only, as `parse` alone takes a sign too.
fn number(field: &str, limit: u8) -> Option<u8> {
    let digits = field.bytes().all(|byte| byte.is_ascii_digit());
    let number = field.parse().ok().filter(|number| *number < limit);
    number.filter(|_| digits)
}

/// The minute and the hours of a `cron` line that lists its hours, and the
/// rest of it: the days.
fn minute_hours_and_days(cron: &str) -> Option<(u8, Vec<u8>, String)> {
    let fields: Vec<&str> = cron.split(' ').collect();
    let [minute, hours, days @ ..] = fields.as_slice() else {
        return None;
    };
    let hours: Option<Vec<u8>> = hours.split(',').map(|hour| number(hour, 24)).collect();
    Some((number(minute, 60)?, hours?, days.join(" ")))
}

/// The problems of the fuzz workflow, given with the document that states its
/// times.
fn problems(workflow: &str, document: &str) -> Vec<String> {
    let parsed = match YamlLoader::load_from_str(workflow) {
        Ok(documents) if documents.len() == 1 => documents.into_iter().next().unwrap(),
        Ok(documents) => return vec![format!("{} YAML documents, not one", documents.len())],
        Err(error) => return vec![format!("not YAML: {error}")],
    };
    let mut found = Vec::new();

    // Every mapping read below is held to its keys, so that GitHub's other keys
    // (a job's own `concurrency`, a schedule's `timezone`) cannot change what
    // the keys that are read say.
    let mut hold = |what: &str, yaml: &Yaml, expected: &[&str]| {
        let keys = keys(yaml);
        if keys != expected {
            found.push(format!("the keys of {what} are {keys:?}, not {expected:?}"));
        }
    };
    let (on, job) = (&parsed["on"], &parsed["jobs"]["fuzz"]);
    hold(
        "the workflow",
        &parsed,
        &["concurrency", "jobs", "name", "on", "permissions"],
    );
    hold("`on`", on, &["schedule", "workflow_dispatch"]);
    let manual = &on["workflow_dispatch"];
    hold("`workflow_dispatch`", manual, &["inputs"]);
    hold("the manual run's inputs", &manual["inputs"], &["seconds"]);
    for entry in on["schedule"].as_vec().into_iter().flatten() {
        hold("a schedule entry", entry, &["cron"]);
    }
    hold(
        "the input `seconds`",
        &manual["inputs"]["seconds"],
        &["default", "description"],
    );
    hold(
        "`concurrency`",
        &parsed["concurrency"],
        &["cancel-in-progress", "group"],
    );
    hold("`jobs`", &parsed["jobs"], &["fuzz"]);
    hold(
        "the job",
        job,
        &["env", "name", "runs-on", "steps", "timeout-minutes"],
    );
    hold(
        "the job's `env`",
        &job["env"],
        &[
            "CARGO_TERM_COLOR",
            "FUZZ_JOBS",
            "FUZZ_SECONDS",
            "FUZZ_TIMEOUT",
        ],
    );
    if parsed["name"].as_str() != Some("Fuzz") {
        found.push("the workflow is not named \"Fuzz\"".to_owned());
    }

    let crons: Vec<&str> = on["schedule"]
        .as_vec()
        .map(|entries| entries.iter().filter_map(|e| e["cron"].as_str()).collect())
        .unwrap_or_default();
    let (mut six_hourly, mut weekly) = (Vec::new(), Vec::new());
    let mut times = Vec::new();
    for cron in &crons {
        let Some((minute, hours, days)) = minute_hours_and_days(cron) else {
            found.push(format!("`{cron}` does not list its times of day"));
            continue;
        };
        // GitHub: "High load times include the start of every hour".
        if minute == 0 {
            found.push(format!("`{cron}` is on the hour"));
        }
        let due: Vec<String> = hours
            .iter()
            .map(|hour| format!("{hour:02}:{minute:02}"))
            .collect();
        for time in &due {
            if times.contains(time) {
                found.push(format!("two runs are due at {time}"));
            }
            times.push(time.clone());
        }
        let six_apart = hours.windows(2).all(|pair| pair[0] + 6 == pair[1]);
        let phrase = match (days.as_str(), due.as_slice()) {
            ("* * *", [first, second, third, last]) if six_apart => {
                six_hourly.push(*cron);
                format!("every six hours, at {first}, {second}, {third} and {last} UTC")
            }
            ("* * 1", [time]) => {
                weekly.push(*cron);
                format!("Mondays {time} UTC")
            }
            _ => {
                found.push(format!(
                    "`{cron}` is neither every six hours nor once on Mondays"
                ));
                continue;
            }
        };
        if !states(document, &phrase) {
            found.push(format!("the document does not give \"{phrase}\""));
        }
    }
    if (six_hourly.len(), weekly.len()) != (1, 1) {
        found.push(format!(
            "not one six-hourly and one weekly `cron` line: {crons:?}"
        ));
    }

    let seconds = job["env"]["FUZZ_SECONDS"].as_str().unwrap_or_default();
    let expected = format!(
        "${{{{ inputs.seconds || (github.event.schedule == '{}' && '900') || '60' }}}}",
        weekly.first().unwrap_or(&"")
    );
    if seconds != expected {
        found.push(format!("FUZZ_SECONDS is `{seconds}`, not `{expected}`"));
    }
    let group = parsed["concurrency"]["group"].as_str().unwrap_or_default();
    if group != GROUP {
        found.push(format!("the concurrency group is `{group}`"));
    }
    let cancel = &parsed["concurrency"]["cancel-in-progress"];
    if cancel.as_bool() != Some(false) {
        found.push(format!("a newer run cancels an older one: {cancel:?}"));
    }

    let permissions = &parsed["permissions"];
    if keys(permissions) != ["contents"] || permissions["contents"].as_str() != Some("read") {
        found.push("the permissions are not `contents: read` alone".to_owned());
    }
    if job["name"].as_str() != Some(JOB) {
        found.push(format!("the job is not named {JOB:?}"));
    }
    let minutes = job["timeout-minutes"].as_i64().unwrap_or_default();
    if !states(document, &format!("{minutes}-minute job")) {
        found.push(format!("the document does not give a {minutes}-minute job"));
    }

    let mut steps = job["steps"].as_vec().cloned().unwrap_or_default();
    for step in &mut steps {
        let Yaml::Hash(step) = step else { continue };
        let name = step.get(&Yaml::String("name".to_owned()));
        let uncompared = matches!(name.and_then(Yaml::as_str), Some(DURATION_CHECK | DROP));
        if let Some(Yaml::String(action)) = step.get_mut(&Yaml::String("uses".to_owned())) {
            let (name, commit) = action.split_once('@').unwrap_or((action, ""));
            if commit.len() != 40 || !commit.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                found.push(format!("`{action}` is not pinned to a commit"));
            }
            *action = name.to_owned();
        }
        if let Some(Yaml::String(script)) = step.get_mut(&Yaml::String("run".to_owned()))
            && uncompared
        {
            *script = "not compared".to_owned();
        }
    }
    let expected = YamlLoader::load_from_str(STEPS).expect("the expected steps are YAML");
    if Some(&steps) != expected[0].as_vec() {
        found.push(format!("the steps are {steps:?}"));
    }
    found
}

/// The committed workflow and the document that states its times.
fn committed() -> (String, String) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |path: &str| {
        std::fs::read_to_string(root.join(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
    };
    (read(".github/workflows/fuzz.yml"), read("docs/fuzzing.md"))
}

#[test]
fn main_is_fuzzed_every_six_hours_and_weekly_and_no_push_or_pull_request_is() {
    let (workflow, document) = committed();
    assert_eq!(problems(&workflow, &document), Vec::<String>::new());
}

#[test]
fn a_broken_fuzz_workflow_is_reported() {
    let (workflow, document) = committed();
    for (from, to, problem) in [
        (
            "  workflow_dispatch:\n",
            "  push:\n    branches: [main]\n  workflow_dispatch:\n",
            "the keys of `on`",
        ),
        (
            "  workflow_dispatch:\n",
            "  pull_request:\n  workflow_dispatch:\n",
            "the keys of `on`",
        ),
        (
            "  workflow_dispatch:\n",
            "  pull_request_target:\n  workflow_dispatch:\n",
            "the keys of `on`",
        ),
        ("name: Fuzz\n", "name: [Fuzz\n", "not YAML"),
        (
            "name: Fuzz\n",
            "name: Other\n---\nname: Fuzz\n",
            "2 YAML documents",
        ),
        (
            "name: Fuzz\n",
            "name: Fuzzing\n",
            "the workflow is not named",
        ),
        (
            "\"13 2,8,14,20 * * *\"",
            "\"0 2,8,14,20 * * *\"",
            "is on the hour",
        ),
        (
            "\"13 2,8,14,20 * * *\"",
            "\"14 2,8,14,20 * * *\"",
            "does not give \"every six hours, at 02:14",
        ),
        (
            "\"13 2,8,14,20 * * *\"",
            "\"13 */6 * * *\"",
            "does not list its times",
        ),
        (
            "\"13 2,8,14,20 * * *\"",
            "\"13 2 * * *\"",
            "neither every six hours",
        ),
        (
            "\"13 2,8,14,20 * * *\"",
            "\"13 2,8,14,21 * * *\"",
            "neither every six hours",
        ),
        (
            "\"13 2,8,14,20 * * *\"",
            "\"17 3,9,15,21 * * *\"",
            "two runs are due at 03:17",
        ),
        (
            "    - cron: \"13 2,8,14,20 * * *\"\n",
            "",
            "not one six-hourly and one weekly",
        ),
        // The weekly time moved and `FUZZ_SECONDS` left behind.
        ("\"17 3 * * 1\"", "\"13 5 * * 1\"", "FUZZ_SECONDS is"),
        ("-${{ github.event.schedule }}", "", "concurrency group is"),
        (
            "      - name: Minimize the corpus\n",
            "      - name: Minimize the corpus\n        continue-on-error: true\n",
            "the steps are",
        ),
        // A failed target would end the run's save.
        (
            "        if: ${{ !cancelled() && steps.fuzz.outcome != 'skipped' && steps.upload.outcome != 'failure' }}\n",
            "",
            "the steps are",
        ),
        // The steps up to the save would run after a failed upload.
        (" && steps.upload.outcome != 'failure'", "", "the steps are"),
        // A second attempt's upload would fail, as the name is taken.
        (
            "name: fuzz-artifacts-${{ github.run_attempt }}\n",
            "name: fuzz-artifacts\n",
            "the steps are",
        ),
        // At the job's timeout GitHub cancels the job; a step's is a failure.
        ("        timeout-minutes: 60\n", "", "the steps are"),
        // A failed shrink would save a corpus that was not wholly shrunk.
        (
            "steps.minimize.outcome == 'success' && ",
            "",
            "the steps are",
        ),
        // An input the shrink dropped would leave the corpus with no copy.
        (
            " && steps.dropped.outcome == 'success'",
            "",
            "the steps are",
        ),
        (
            "      - name: Drop the inputs that failed\n",
            "      - name: Drop nothing\n",
            "the steps are",
        ),
        ("-${{ github.ref }}", "", "concurrency group is"),
        (
            "cancel-in-progress: false",
            "cancel-in-progress: true",
            "cancels an older one",
        ),
        (
            "cancel-in-progress: false",
            "cancel-in-progress: ${{ github.event_name != 'schedule' }}",
            "cancels an older one",
        ),
        ("  contents: read\n", "  contents: write\n", "permissions"),
        (
            "  contents: read\n",
            "  contents: read\n  issues: write\n",
            "permissions",
        ),
        (
            "    name: Fuzz all targets\n",
            "    name: Fuzz all targets\n    permissions: write-all\n",
            "the keys of the job are",
        ),
        (
            "    name: Fuzz all targets\n",
            "    name: Fuzz\n",
            "not named",
        ),
        (
            "jobs:\n",
            "jobs:\n  other:\n    runs-on: ubuntu-latest\n",
            "the keys of `jobs`",
        ),
        // `actions/cache` also saves, when the job ends.
        (
            "corpus\n        uses: actions/cache/restore@",
            "corpus\n        uses: actions/cache@",
            "the steps are",
        ),
        (
            "      - name: Fuzz every target in fuzz/targets.txt\n",
            "      - name: Save early\n        uses: actions/cache/save@v4\n      - name: Fuzz every target in fuzz/targets.txt\n",
            "the steps are",
        ),
        (
            "name: Fuzz\n",
            "name: Fuzz\nenv:\n  FUZZ_TARGETS: parse_pe\n",
            "the keys of the workflow",
        ),
        (
            "  workflow_dispatch:\n",
            "  workflow_dispatch:\n    other: 1\n",
            "the keys of `workflow_dispatch`",
        ),
        (
            "      seconds:\n",
            "      duration:\n",
            "the keys of the manual run's inputs",
        ),
        // The stated times are UTC.
        (
            "    - cron: \"17 3 * * 1\"\n",
            "    - cron: \"17 3 * * 1\"\n      timezone: Asia/Tokyo\n",
            "the keys of a schedule entry",
        ),
        // More than one run of a group would wait.
        (
            "concurrency:\n",
            "concurrency:\n  queue: max\n",
            "the keys of `concurrency`",
        ),
        // No two runs would share a group.
        (
            "-${{ github.event.schedule }}",
            "-${{ github.event.schedule }}-${{ github.sha }}",
            "concurrency group is",
        ),
        // The job's own would cancel a run on main.
        (
            "    name: Fuzz all targets\n",
            "    name: Fuzz all targets\n    concurrency:\n      group: fuzz\n      cancel-in-progress: true\n",
            "the keys of the job are",
        ),
        (
            "    name: Fuzz all targets\n",
            "    name: Fuzz all targets\n    if: github.event_name == 'schedule'\n",
            "the keys of the job are",
        ),
        (
            "      CARGO_TERM_COLOR: always\n",
            "      CARGO_TERM_COLOR: always\n      FUZZ_TARGETS: parse_pe\n",
            "the keys of the job's `env`",
        ),
        // "345-minute job" ends in "45-minute job".
        (
            "timeout-minutes: 345",
            "timeout-minutes: 45",
            "does not give a 45-minute job",
        ),
        // The duration check would refuse a boolean.
        (
            "      seconds:\n",
            "      seconds:\n        type: boolean\n",
            "the keys of the input `seconds`",
        ),
        (
            "\"13 2,8,14,20 * * *\"",
            "\"+13 2,8,14,20 * * *\"",
            "does not list its times",
        ),
        (
            "\"13 2,8,14,20 * * *\"",
            "\"13 +2,8,14,20 * * *\"",
            "does not list its times",
        ),
        (
            "\"13 2,8,14,20 * * *\"",
            "\"13 8,14,20,26 * * *\"",
            "does not list its times",
        ),
        (
            "\"17 3 * * 1\"",
            "\"17 4 * * 1\"",
            "does not give \"Mondays 04:17 UTC\"",
        ),
        (
            "timeout-minutes: 345",
            "timeout-minutes: 400",
            "does not give a 400-minute job",
        ),
        (
            "        run: make fuzz\n",
            "        run: make fuzz\n        continue-on-error: true\n",
            "the steps are",
        ),
        (
            "\"13 2,8,14,20 * * *\"",
            "\"13 2,8,14,20 * * 1\"",
            "neither every six hours",
        ),
        (
            "\"17 3 * * 1\"",
            "\"17 3,9 * * 1\"",
            "neither every six hours",
        ),
        // 41 digits, then 40 characters that are none.
        (
            "actions/checkout@",
            "actions/checkout@a",
            "not pinned to a commit",
        ),
        (
            "actions/checkout@",
            "actions/checkout@zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz # ",
            "not pinned to a commit",
        ),
        (
            // What follows, the pinned commit, becomes a comment.
            "actions/checkout@",
            "actions/checkout@v4 # ",
            "not pinned to a commit",
        ),
    ] {
        assert_eq!(workflow.matches(from).count(), 1, "{from:?}");
        let found = problems(&workflow.replace(from, to), &document);
        assert!(
            found.iter().any(|text| text.contains(problem)),
            "{from:?} -> {to:?}: {found:?}"
        );
    }
}

/// The script of the step [`DROP`], run with `bash -e` in a scratch tree:
/// each corpus file with the bytes of an input that failed goes, whatever its
/// name, from the corpus of the target that failed alone, and an input that was
/// slow and did not fail stays. The shrink that follows would keep an input that
/// leaks, and can keep one that takes little more than the timeout, which libFuzzer reads
/// off a timer that rings about twice in the timeout.
#[cfg(unix)]
#[test]
fn the_inputs_that_failed_leave_the_corpus_of_their_target() {
    use std::{fs, process::Command};

    let (workflow, _) = committed();
    let workflow = &YamlLoader::load_from_str(&workflow).unwrap()[0];
    let mut steps = workflow["jobs"]["fuzz"]["steps"].as_vec().unwrap().iter();
    let step = steps.find(|step| step["name"].as_str() == Some(DROP));
    let script = step.expect(DROP)["run"].as_str().unwrap();

    let tree = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-fuzz-drop-{}", std::process::id()));
    let _remove = crate::Scratch::new(&tree);
    let run = || {
        let output = Command::new("bash")
            .args(["-e", "-c"])
            .arg(script)
            .current_dir(&tree)
            .output()
            .expect("bash runs");
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success() && errors.is_empty(), "{errors}");
    };
    // With no artifacts at all it does nothing.
    run();

    for (path, bytes) in [
        ("artifacts/a/crash-1", "crash"),
        ("artifacts/a/leak-2", "leak"),
        ("artifacts/a/oom-3", "oom"),
        ("artifacts/a/timeout-4", "timeout"),
        ("artifacts/a/slow-unit-5", "slow"),
        ("corpus/a/1", "crash"),
        ("corpus/a/seed.der", "crash"),
        ("corpus/a/2", "leak"),
        ("corpus/a/3", "oom"),
        ("corpus/a/4", "timeout"),
        ("corpus/a/5", "slow"),
        // As long as an input that failed, but another.
        ("corpus/a/6", "crisp"),
        ("corpus/b/1", "crash"),
        // An input a target failed on before it had a corpus.
        ("artifacts/c/crash-1", "crash"),
    ] {
        let path = tree.join("fuzz").join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }
    fs::create_dir_all(tree.join("fuzz/artifacts/b")).unwrap();
    run();
    let left = |target: &str| {
        let files = fs::read_dir(tree.join("fuzz/corpus").join(target)).unwrap();
        let mut names: Vec<_> = files
            .map(|file| file.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    assert_eq!(left("a"), ["5", "6"]);
    assert_eq!(left("b"), ["1"]);
}

/// The script of the step [`DURATION_CHECK`], run with the job's `FUZZ_JOBS`: what
/// may take 270 minutes is the rounds of targets, not the targets.
#[cfg(unix)]
#[test]
fn the_rounds_of_targets_share_270_minutes() {
    use std::{fs, process::Command};

    let (workflow, _) = committed();
    let workflow = &YamlLoader::load_from_str(&workflow).unwrap()[0];
    let job = &workflow["jobs"]["fuzz"];
    let jobs = job["env"]["FUZZ_JOBS"].as_i64().expect("FUZZ_JOBS");
    assert_eq!(jobs, 4);
    let mut steps = job["steps"].as_vec().unwrap().iter();
    let step = steps.find(|step| step["name"].as_str() == Some(DURATION_CHECK));
    let script = step.expect(DURATION_CHECK)["run"].as_str().unwrap();

    let tree = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-fuzz-duration-{}", std::process::id()));
    let _remove = crate::Scratch::new(&tree);
    fs::create_dir_all(tree.join("fuzz")).unwrap();
    let env = tree.join("env");
    // Whether the script passes, and the seconds it sets instead of those given.
    let check = |targets: usize, seconds: &str, event: &str| {
        fs::write(
            tree.join("fuzz/targets.txt"),
            "target der\n".repeat(targets),
        )
        .unwrap();
        fs::write(&env, "").unwrap();
        let status = Command::new("bash")
            .args(["-e", "-c"])
            .arg(script.replace("${{ github.event_name }}", event))
            .current_dir(&tree)
            .env("FUZZ_JOBS", jobs.to_string())
            .env("FUZZ_SECONDS", seconds)
            .env("GITHUB_ENV", &env)
            .output()
            .expect("bash runs")
            .status;
        (status.success(), fs::read_to_string(&env).unwrap())
    };
    let shortened = |seconds: u32| (true, format!("FUZZ_SECONDS={seconds}\n"));
    let (kept, refused) = ((true, String::new()), (false, String::new()));
    let (manual, schedule) = ("workflow_dispatch", "schedule");
    // 27 and 28 targets are seven rounds, 29 are eight.
    for targets in [27, 28] {
        assert_eq!(check(targets, "2314", manual), kept);
        assert_eq!(check(targets, "2315", manual), refused);
        assert_eq!(check(targets, "2315", schedule), shortened(2314));
    }
    assert_eq!(check(29, "2026", schedule), shortened(2025));
    // The weekly 900 seconds are cut from the 73rd target on.
    assert_eq!(check(72, "900", schedule), kept);
    assert_eq!(check(73, "900", schedule), shortened(852));
    assert_eq!(check(0, "60", schedule), refused);
    assert_eq!(check(27, "0", manual), refused);
}

/// `make fuzz` and `make fuzz-cmin`, two targets at a time, with a stand-in for
/// Cargo that fails for `one`, which does not build, and `three`: every target runs with its own
/// arguments, `one` and `two` at once and no three together, the run fails and
/// names both that failed, and each line has its target's name, one longer than
/// a pipe takes at once too.
#[cfg(unix)]
#[test]
fn every_target_runs_and_each_that_failed_is_named() {
    use std::{collections::BTreeMap, fs, process::Command};

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-fuzz-targets-{}", std::process::id()));
    let _remove = crate::Scratch::new(&dir);
    let cargo = dir.join("cargo");
    // `one` and `two` each wait for the other to start, ten seconds at most.
    let script = r#"#!/bin/sh
case "$2 $5" in "build one") exit 1 ;; run* | cmin*) ;; *) exit 0 ;; esac
cd "$(dirname "$0")/state" || exit 1
target="$5" other=
case "$target" in one) other=two ;; two) other=one ;; esac
: >"running-$target"
: >"started-$target"
turns=0
while [ -n "$other" ] && [ ! -e "started-$other" ] && [ "$turns" -lt 1000 ]; do
  sleep 0.01
  turns=$((turns + 1))
done
[ "$turns" -lt 1000 ] || echo "alone"
[ "$(ls | grep -c '^running-')" -le 2 ] || echo "too many"
echo "$*"
cat ../lines
if [ "$2" = run ]; then printf '#3\tINITED cov: 1\nDone 4 runs in 1 second(s)\n'; fi
printf 'no newline' >&2
rm "running-$target"
case "$target" in one | three) exit 1 ;; esac
"#;
    crate::stand_in(&cargo, script);
    // Enough for two targets to be writing at once.
    let long = vec!["x".repeat(200_000); 100];
    fs::write(dir.join("lines"), long.join("\n") + "\n").unwrap();
    let state = dir.join("state");
    let run = |rule: &str, targets: &str, jobs: &str| {
        let _ = fs::remove_dir_all(&state);
        fs::create_dir_all(&state).unwrap();
        let output = Command::new("make")
            .args(["-s", "--no-print-directory", "-o", "fuzz-seed"])
            .args(["-o", "fuzz-purge", rule, "FUZZ_HOST=host"])
            .args(["FUZZ_SECONDS=7", "FUZZ_FLAGS=-flag"])
            .arg(format!("FUZZ_CARGO={}", cargo.display()))
            .arg(format!("FUZZ_TARGETS={targets}"))
            .arg(format!("FUZZ_JOBS={jobs}"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("make runs");
        let printed = String::from_utf8(output.stdout).unwrap();
        (output.status.success(), printed)
    };

    for (rule, command, flags) in [
        ("fuzz", "run", "-flag -reload=0 -stop_file="),
        ("fuzz-cmin", "cmin", "-flag"),
    ] {
        let ends = ["#3\tINITED cov: 1", "Done 4 runs in 1 second(s)"];
        let ends = if command == "run" { &ends[..] } else { &[] };
        let (passed, printed) = run(rule, "one two three four", "2");
        assert!(!passed, "{rule}");
        let mut lines: Vec<&str> = printed.lines().collect();
        assert_eq!(
            lines.pop(),
            Some("fuzz targets failed: one three"),
            "{rule}"
        );
        let mut by_target: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for line in lines {
            let (target, line) = line.split_once(": ").expect("a target's name");
            by_target.entry(target).or_default().push(line);
        }
        let targets: Vec<&str> = by_target.keys().copied().collect();
        assert_eq!(targets, ["four", "one", "three", "two"], "{rule}");
        for (target, mut lines) in by_target {
            // Each target has a file of its own, in a directory of the run.
            if let Some((start, file)) = lines[0].split_once("-stop_file=") {
                assert!(file.ends_with(&format!("/{target}.stop")), "{file}");
                lines[0] = &lines[0][..start.len() + "-stop_file=".len()];
            }
            let mut expected = vec![format!("fuzz {command} --target host {target} -- {flags}")];
            expected.extend(long.clone());
            expected.extend(ends.iter().map(|&line| line.to_owned()));
            expected.push("no newline".to_owned());
            assert!(lines == expected, "{rule}: {target}");
        }
        assert!(run(rule, "two one four", "2").1.contains("failed: one\n"));
        assert!(run(rule, "four", "1").0, "{rule}");
        // `xargs -P 0` would run all at once.
        assert!(!run(rule, "four", "0").0, "{rule}");
    }
}

/// `FUZZ_SECONDS` count from the end of the loading of a target's corpus, which can
/// take longer than they are, and a target that tried no input but those of its
/// corpus fails by name, though libFuzzer calls that a success.
#[cfg(unix)]
#[test]
fn a_target_has_its_seconds_after_it_has_loaded_its_corpus() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-fuzz-loading-{}", std::process::id()));
    let _remove = crate::Scratch::new(&dir);
    let cargo = dir.join("cargo");
    // The seconds are written `01`, which the workflow's check lets through.
    // `slow` loads for longer than it may fuzz. `early` ends at the end of its
    // loading, `never` before it. Each says if it is stopped too soon or never.
    let script = r#"#!/bin/sh
[ "$2" = run ] || exit 0
target="$5"
for word in "$@"; do stop="${word#-stop_file=}"; done
case "$target" in
never) echo "Done 3 runs in 0 second(s)"; exit 0 ;;
slow) sleep 2 ;;
esac
[ ! -s "$stop" ] || echo "stopped while it loaded"
printf '#3\tINITED cov: 1\n'
[ "$target" != early ] || { echo "Done 3 runs in 0 second(s)"; exit 0; }
sleep 0.5
[ ! -s "$stop" ] || echo "stopped early"
turns=0
while [ ! -s "$stop" ] && [ "$turns" -lt 1000 ]; do sleep 0.01; turns=$((turns + 1)); done
[ -s "$stop" ] || echo "not stopped"
echo "Done 12 runs in 3 second(s)"
"#;
    crate::stand_in(&cargo, script);
    let output = std::process::Command::new("make")
        .args(["-s", "--no-print-directory", "-o", "fuzz-seed", "fuzz"])
        .args(["FUZZ_HOST=host", "FUZZ_SECONDS=01", "FUZZ_JOBS=4"])
        .arg(format!("FUZZ_CARGO={}", cargo.display()))
        .arg("FUZZ_TARGETS=slow early never quick")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("make runs");
    assert!(!output.status.success());
    let printed = String::from_utf8(output.stdout).unwrap();
    let mut lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines.pop(), Some("fuzz targets failed: early never"));
    lines.sort_unstable();
    let expected = [
        "early: #3\tINITED cov: 1",
        "early: Done 3 runs in 0 second(s)",
        "early: tried no input but those of its corpus",
        "never: Done 3 runs in 0 second(s)",
        "never: tried no input but those of its corpus",
        "quick: #3\tINITED cov: 1",
        "quick: Done 12 runs in 3 second(s)",
        "slow: #3\tINITED cov: 1",
        "slow: Done 12 runs in 3 second(s)",
    ];
    assert_eq!(lines, expected);
}

/// The corpus is seeded, or an excluded fixture taken out of it, and the targets are
/// built before the first one runs: else a target is fuzzed beside a compiler, and
/// the shrink keeps an input the seeding leaves out.
#[cfg(unix)]
#[test]
fn the_corpus_and_the_targets_are_ready_before_a_target_runs() {
    for (rule, corpus) in [
        ("fuzz", "./fuzz/seed-corpus.sh"),
        ("fuzz-cmin", "./fuzz/seed-corpus.sh purge"),
    ] {
        let commands = crate::cycle::dry_run(rule);
        let at = |what: &str, found: &dyn Fn(&str) -> bool| {
            let place = commands.iter().position(|command| found(command));
            place.unwrap_or_else(|| panic!("{rule}: no {what}: {commands:?}"))
        };
        let seeded = at("corpus", &|command| command == corpus);
        let built = at("build", &|command| command.contains(" fuzz build "));
        let run = at("run", &|command| command.contains("each-target.sh"));
        assert!(seeded < run && built < run, "{rule}: {commands:?}");
    }
}

/// libFuzzer's limit on an input is of the clock. On the job's machine four targets
/// at a time about double what an input takes (docs/fuzzing.md, "Continuous
/// integration"), so the job gives twice the ten seconds of a target that runs alone.
#[cfg(unix)]
#[test]
fn an_input_has_twice_the_time_where_four_targets_share_the_machine() {
    let (workflow, _) = committed();
    let env = &YamlLoader::load_from_str(&workflow).unwrap()[0]["jobs"]["fuzz"]["env"];
    let (jobs, timeout) = (&env["FUZZ_JOBS"], &env["FUZZ_TIMEOUT"]);
    assert_eq!((jobs.as_i64(), timeout.as_i64()), (Some(4), Some(20)));
    // As the job gives them, in the environment, and as a session without them.
    for (given, jobs, seconds) in [(true, "4", "20"), (false, "1", "10")] {
        for rule in ["fuzz", "fuzz-cmin"] {
            let mut make = std::process::Command::new("make");
            make.args(["-n", "-s", "--no-print-directory", "FUZZ_HOST=host", rule])
                .current_dir(env!("CARGO_MANIFEST_DIR"));
            for name in ["MAKEFLAGS", "FUZZ_FLAGS", "FUZZ_JOBS", "FUZZ_TIMEOUT"] {
                make.env_remove(name);
            }
            if given {
                make.env("FUZZ_JOBS", jobs).env("FUZZ_TIMEOUT", seconds);
            }
            let output = make.output().expect("make runs");
            let commands = String::from_utf8(output.stdout).unwrap();
            let words: Vec<&str> = commands.split_whitespace().collect();
            let limits: Vec<&&str> = words
                .iter()
                .filter(|word| word.starts_with("-timeout"))
                .collect();
            assert_eq!(limits, [&format!("-timeout={seconds}")], "{rule}");
            let script = words
                .iter()
                .position(|word| word.ends_with("each-target.sh"));
            assert_eq!(words[script.expect("the script") + 1], jobs, "{rule}");
        }
    }
}

/// Cargo's arguments for the Clippy run that type-checks every fuzz target.
#[cfg(target_os = "linux")]
const FUZZ_CLIPPY: &str = "clippy --manifest-path fuzz/Cargo.toml --locked -- -D warnings";

/// What `make` prints and whether it succeeds, for `makefile` run in the
/// repository with no variable but `PATH`, whose first directory is `bin`.
#[cfg(target_os = "linux")]
fn make(bin: &Path, makefile: &Path, args: &[&str]) -> (bool, Vec<String>) {
    let path = std::env::var_os("PATH").expect("PATH is set");
    let path = std::iter::once(bin.to_owned()).chain(std::env::split_paths(&path));
    let output = std::process::Command::new("make")
        .args(["-s", "--no-print-directory", "-f"])
        .arg(makefile)
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env_clear()
        .env("PATH", std::env::join_paths(path).unwrap())
        .output()
        .expect("make runs");
    let printed = String::from_utf8(output.stdout).unwrap();
    let lines = printed.lines().map(str::to_owned).collect();
    (output.status.success(), lines)
}

/// The problems of the Lint job of `ci.yml`, and of what `make lint` and
/// `make fuzz-lint` do with `makefile`. `make` is asked and no rule is read,
/// so the spelling of a rule does not matter. `dir` holds a stand-in `cargo`
/// that fails for [`FUZZ_CLIPPY`] alone.
#[cfg(target_os = "linux")]
fn lint_problems(ci: &str, makefile: &str, dir: &Path) -> Vec<&'static str> {
    let mut found = Vec::new();
    let ci = &YamlLoader::load_from_str(ci).expect("ci.yml is YAML")[0];
    let job = &ci["jobs"]["lint"];
    let steps = job["steps"].as_vec().into_iter().flatten();
    let lint: Vec<&Yaml> = steps
        .filter(|step| step["run"].as_str() == Some("make fuzz-lint"))
        .collect();
    // A step's own `if` or `continue-on-error` would skip it or hide a failure.
    if lint.len() != 1 || keys(lint[0]) != ["name", "run"] {
        found.push("the Lint job does not run `make fuzz-lint` in one plain step");
    }
    // The Makefile takes `CARGO` from the environment.
    if !ci["env"].is_badvalue() || keys(&job["env"]) != ["CARGO_TERM_COLOR"] {
        found.push("the Lint job's environment has another variable");
    }

    let path = dir.join("Makefile");
    std::fs::write(&path, makefile).unwrap();
    // A dry run prints a command without a `-` before it, so `fuzz-lint` is
    // run, with the stand-in alone: `-o` leaves out `fuzz-check`, whose own
    // failure says nothing of Clippy.
    let (passed, printed) = make(dir, &path, &["-o", "fuzz-check", "fuzz-lint"]);
    if passed || !printed.contains(&format!("stand-in: {FUZZ_CLIPPY}")) {
        found.push("`make fuzz-lint` does not fail when Clippy fails on the fuzz crate");
    }
    // `make lint` runs far more, so it is a dry run.
    let (_, printed) = make(dir, &path, &["-n", "lint"]);
    if !printed.contains(&format!("cargo {FUZZ_CLIPPY}")) {
        found.push("`make lint` does not list Clippy on the fuzz crate");
    }
    found
}

#[cfg(target_os = "linux")]
#[test]
fn lint_runs_clippy_on_the_fuzz_crate() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let ci = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).unwrap();
    let makefile = std::fs::read_to_string(root.join("Makefile")).unwrap();
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("repository-fuzz-lint-{}", std::process::id()));
    let _remove = crate::Scratch::new(&dir);
    let cargo = dir.join("cargo");
    let script = format!("#!/bin/sh\necho \"stand-in: $*\"\n[ \"$*\" != \"{FUZZ_CLIPPY}\" ]\n");
    crate::stand_in(&cargo, &script);
    assert_eq!(lint_problems(&ci, &makefile, &dir), Vec::<&str>::new());

    let step = "the Lint job does not run `make fuzz-lint` in one plain step";
    let variable = "the Lint job's environment has another variable";
    let run = "        run: make fuzz-lint\n";
    let twice = format!("{run}      - name: Again\n{run}");
    let color = "    name: Lint\n    runs-on: ubuntu-latest\n    timeout-minutes: 20\n    env:\n";
    let stubbed = format!("{color}      CARGO: \"true\"\n");
    for (from, to, problem) in [
        (run, "        run: cargo fmt --check\n", step),
        (run, "        run: make fuzz-lint || true\n", step),
        (
            run,
            "        run: make fuzz-lint\n        if: github.event_name == 'push'\n",
            step,
        ),
        (
            run,
            "        run: make fuzz-lint\n        continue-on-error: true\n",
            step,
        ),
        (run, &twice, step),
        (color, &stubbed, variable),
        ("\njobs:\n", "\nenv:\n  CARGO: \"true\"\njobs:\n", variable),
    ] {
        assert_eq!(ci.matches(from).count(), 1, "{from:?}");
        let found = lint_problems(&ci.replace(from, to), &makefile, &dir);
        assert_eq!(found, [problem], "{to:?}");
    }

    // A failing `fuzz-check` is no problem of these rules.
    let check = "\nfuzz-check:\n\t./fuzz/check.sh\n";
    assert_eq!(makefile.matches(check).count(), 1);
    let drifted = makefile.replace(check, "\nfuzz-check:\n\tfalse\n");
    assert_eq!(lint_problems(&ci, &drifted, &dir), Vec::<&str>::new());

    let fails = "`make fuzz-lint` does not fail when Clippy fails on the fuzz crate";
    let lists = "`make lint` does not list Clippy on the fuzz crate";
    let line = format!("\t$(CARGO) {FUZZ_CLIPPY}\n");
    let ignored = line.replace("\t$", "\t-$");
    let allowed = line.replace(" -- -D warnings", "");
    let other = line.replace("fuzz/Cargo.toml", "limbo/Cargo.toml");
    let forgiven = line.replace('\n', " || true\n");
    let seed = "\n.PHONY: fuzz-seed\n";
    let second = |rule: &str| {
        format!(
            "\n{rule} fuzz-check\n\t$(CARGO) fmt --check --manifest-path fuzz/Cargo.toml\n{seed}"
        )
    };
    let (same, spaced) = (second("fuzz-lint:"), second("fuzz-lint :"));
    for (from, to, problems) in [
        ("\nlint: fuzz-lint ", "\nlint: ", &[lists][..]),
        (&line, "", &[fails, lists]),
        // It fails, but not because Clippy did.
        (&line, "\tfalse\n", &[fails, lists]),
        // The dry run cannot tell these two from the real one.
        (&line, &ignored, &[fails]),
        (seed, "\n.IGNORE:\n\n.PHONY: fuzz-seed\n", &[fails]),
        (&line, &allowed, &[fails, lists]),
        (&line, &other, &[fails, lists]),
        (&line, &forgiven, &[fails, lists]),
        (seed, &same, &[fails, lists]),
        (seed, &spaced, &[fails, lists]),
        ("CARGO ?= cargo\n", "CARGO := true\n", &[fails, lists]),
    ] {
        assert_eq!(makefile.matches(from).count(), 1, "{from:?}");
        let found = lint_problems(&ci, &makefile.replace(from, to), &dir);
        assert_eq!(found, problems, "{to:?}");
    }
}
