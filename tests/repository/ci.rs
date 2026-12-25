//! BUILD-T040: what starts `.github/workflows/ci.yml` and where its jobs run.
//! No push or pull request tests on macOS, so a schedule or a start by hand
//! that is lost would leave macOS untested with every check green.
//! BUILD-T051: the two jobs that share the library's reduced feature sets
//! run, between them, every command of `LIBRARY_COMMANDS` once, and
//! `cargo test` alone compiles the dependencies optimised.
//! BUILD-T052: the two lint jobs run, between them, every command of
//! `make lint` once.
//! BUILD-T008: `msrv` builds both packages, their tests and the engine without
//! std on the declared `rust-version`.
//! BUILD-T029: `verify` runs the release program with its stdout closed.

use yaml_rust2::{Yaml, YamlLoader};

use crate::{
    build_cache::is_cache_step,
    tasks::{read, root},
};

/// The runners of the `verify` job. It is compared as text: GitHub alone
/// evaluates it.
const RUNNERS: &str = "${{ fromJSON((github.event_name == 'schedule' || \
     github.event_name == 'workflow_dispatch') && '[\"ubuntu-latest\", \"macos-latest\"]' \
     || '[\"ubuntu-latest\"]') }}";

/// The group whose runs wait for or cancel each other, compared as text too.
const GROUP: &str = "rust-${{ github.workflow }}-${{ github.event_name }}-${{ github.ref }}";

/// When a newer run cancels an older one of its group, compared as text too.
const CANCELS: &str = "${{ github.ref != 'refs/heads/main' }}";

/// The jobs that share the commands below and run side by side.
const LIBRARY_JOBS: [&str; 2] = ["library-features", "verification-features"];

/// What the two jobs run between them: no other line, and none twice. Which
/// job runs which is free, so that the two can be balanced.
const LIBRARY_COMMANDS: [&str; 15] = [
    "cargo clippy --locked -p rssig-engine --lib --no-default-features --target thumbv7em-none-eabi -- -D warnings",
    "cargo clippy --locked -p rssig-engine --lib --no-default-features --features xml --target thumbv7em-none-eabi -- -D warnings",
    "cargo clippy --locked -p rssig-engine --lib --no-default-features --features verify-core --target thumbv7em-none-eabi -- -D warnings",
    "cargo test --locked -p rssig-engine --no-default-features --features verify-core",
    "cargo test --locked -p rssig-engine --no-default-features",
    "cargo test --locked -p rssig-engine --no-default-features --features xml",
    "cargo test --locked -p rssig-engine --no-default-features --features std",
    "cargo test --locked -p rssig-engine --no-default-features --features msi",
    "cargo test --locked -p rssig-engine --no-default-features --features appx",
    "cargo clippy -p rssig-engine --all-targets --locked --no-default-features --features msi,appx -- -D warnings",
    "cargo test --locked -p rssig-engine --no-default-features --features verify",
    "cargo test --locked -p rssig-engine --no-default-features --features retrieval",
    "cargo test --locked -p rssig --no-default-features --features crl-fetch",
    "cargo test --locked -p rssig --no-default-features --features system-roots",
    "cargo test --locked -p rssig --no-default-features --features cli",
];

/// Whether `mapping` has no key but `known`.
fn only_keys(mapping: &Yaml, known: &[&str]) -> bool {
    mapping.as_hash().is_some_and(|mapping| {
        mapping
            .keys()
            .all(|key| key.as_str().is_some_and(|key| known.contains(&key)))
    })
}

/// Whether `cron` names one minute of one hour of every day, the minute not 0
/// (GitHub delays or drops scheduled runs most at the start of an hour).
fn daily_off_the_hour(cron: &str) -> bool {
    let fields: Vec<&str> = cron.split(' ').collect();
    let [minute, hour, "*", "*", "*"] = fields.as_slice() else {
        return false;
    };
    matches!(minute.parse::<u8>(), Ok(1..=59)) && matches!(hour.parse::<u8>(), Ok(0..=23))
}

/// What is wrong with the workflow `text`. Each mapping a rule reads is
/// compared whole or held to the keys read, so that no other key undoes the
/// rule, but the workflow, its jobs and `strategy`: of those only the keys
/// named here are judged.
fn problems(text: &str) -> Vec<&'static str> {
    let documents = YamlLoader::load_from_str(text).unwrap();
    let [workflow] = documents.as_slice() else {
        return vec!["not one YAML document"];
    };
    let mut problems = Vec::new();
    let mut require = |holds: bool, problem| {
        if !holds {
            problems.push(problem);
        }
    };
    let keys = |mapping: &Yaml| mapping.as_hash().map(|mapping| mapping.len());
    let on = &workflow["on"];
    let crons = on["schedule"].as_vec().map(Vec::as_slice);
    require(
        matches!(crons, Some([one]) if one["cron"].as_str().is_some_and(daily_off_the_hour)),
        "the schedule is not one daily run off the hour",
    );
    // Such as `timezone`, in which the hour and the minute would be read.
    require(
        crons.is_some_and(|crons| crons.iter().all(|one| keys(one) == Some(1))),
        "the schedule has another key than `cron`",
    );
    require(
        on["workflow_dispatch"] == Yaml::Null,
        "it cannot be started by hand without inputs",
    );
    let triggers = ["push", "pull_request", "workflow_dispatch", "schedule"];
    require(
        on.as_hash().is_some_and(|on| {
            on.keys()
                .all(|key| key.as_str().is_some_and(|key| triggers.contains(&key)))
        }),
        "something else starts it too",
    );
    // Compared whole, so that no filter leaves a push or a pull request out.
    let main = YamlLoader::load_from_str("branches: [main]").unwrap();
    require(
        on["push"] == main[0],
        "it does not run on every push to main",
    );
    require(
        on["pull_request"] == Yaml::Null,
        "it does not run on every pull request",
    );
    require(
        workflow["jobs"]["verify"]["strategy"]["matrix"]["os"].as_str() == Some(RUNNERS),
        "`verify` does not run on macOS on the schedule and by hand only",
    );
    let verify = &workflow["jobs"]["verify"];
    require(
        verify["runs-on"].as_str() == Some("${{ matrix.os }}"),
        "`verify` does not run on its matrix",
    );
    require(
        keys(&verify["strategy"]["matrix"]) == Some(1),
        "the matrix of `verify` has another key than `os`",
    );
    let jobs = workflow["jobs"].as_hash().unwrap();
    let no_job_has = |key: &str| jobs.values().all(|job| job[key].is_badvalue());
    require(no_job_has("if"), "a job has a condition");
    require(no_job_has("needs"), "a job waits for another");
    require(
        no_job_has("continue-on-error"),
        "a job may fail and leave the run green",
    );
    require(
        jobs.iter().all(|(name, job)| {
            name.as_str() == Some("verify") || job["runs-on"].as_str() == Some("ubuntu-latest")
        }),
        "a job other than `verify` does not run on ubuntu-latest",
    );
    require(no_job_has("permissions"), "a job sets its own permissions");
    require(
        workflow["concurrency"]["group"].as_str() == Some(GROUP),
        "its concurrency group is not one for each event and branch",
    );
    require(
        no_job_has("concurrency"),
        "a job has a concurrency group of its own",
    );
    require(
        workflow["concurrency"]["cancel-in-progress"].as_str() == Some(CANCELS),
        "a newer run cancels others than a pull request's or a branch's",
    );
    // Such as `queue`, which decides whether a waiting run is replaced.
    require(
        keys(&workflow["concurrency"]) == Some(2),
        "its concurrency has another key than `group` and `cancel-in-progress`",
    );
    let read_only = YamlLoader::load_from_str("contents: read").unwrap();
    require(
        workflow["permissions"] == read_only[0],
        "it has more than read permission",
    );
    problems
}

#[test]
fn macos_is_tested_daily_and_by_hand_and_on_no_push() {
    let text = read(".github/workflows/ci.yml");
    assert_eq!(problems(&text), Vec::<&str>::new());
    // Each rule finds a copy broken in that way, and nothing else in it. The
    // schedules are made from the file's own, which may be any daily one.
    let cron = YamlLoader::load_from_str(&text).unwrap()[0]["on"]["schedule"][0]["cron"]
        .as_str()
        .unwrap()
        .to_owned();
    let weekly = format!("{}1", cron.strip_suffix('*').unwrap());
    let on_the_hour = format!("0 {}", cron.split_once(' ').unwrap().1);
    let verify = "    name: Verify (${{ matrix.os }})\n";
    let conditional = format!("{verify}    if: github.event_name != 'schedule'\n");
    let waiting = format!("{verify}    needs: lint\n");
    let forgiven = format!("{verify}    continue-on-error: true\n");
    let grouped = format!("{verify}    concurrency: {{group: verify, cancel-in-progress: true}}\n");
    let writing = format!("{verify}    permissions: write-all\n");
    for (from, to, problem) in [
        (
            cron.as_str(),
            weekly.as_str(),
            "the schedule is not one daily run off the hour",
        ),
        (
            &cron,
            &on_the_hour,
            "the schedule is not one daily run off the hour",
        ),
        (
            "  schedule:\n    - ",
            "  schedule:\n    - timezone: Asia/Kolkata\n      ",
            "the schedule has another key than `cron`",
        ),
        (
            "  workflow_dispatch:\n",
            "",
            "it cannot be started by hand without inputs",
        ),
        (
            "  workflow_dispatch:\n",
            "  workflow_dispatch:\n    inputs: {os: {required: true}}\n",
            "it cannot be started by hand without inputs",
        ),
        (
            "  push:\n    branches: [main]\n",
            "",
            "it does not run on every push to main",
        ),
        (
            "  pull_request:\n",
            "  pull_request:\n  pull_request_target:\n",
            "something else starts it too",
        ),
        (
            "  pull_request:\n",
            "",
            "it does not run on every pull request",
        ),
        (
            "github.event_name == 'schedule'",
            "github.event_name == 'push'",
            "`verify` does not run on macOS on the schedule and by hand only",
        ),
        (
            "    runs-on: ${{ matrix.os }}\n",
            "    runs-on: macos-latest\n",
            "`verify` does not run on its matrix",
        ),
        (
            "      matrix:\n",
            "      matrix:\n        include: [{os: macos-latest}]\n",
            "the matrix of `verify` has another key than `os`",
        ),
        (verify, &conditional, "a job has a condition"),
        (
            "    name: Lint\n",
            "    name: Lint\n    if: false\n",
            "a job has a condition",
        ),
        (verify, &waiting, "a job waits for another"),
        (verify, &forgiven, "a job may fail and leave the run green"),
        (
            "    name: Packaged crates\n    runs-on: ubuntu-latest\n",
            "    name: Packaged crates\n    runs-on: macos-latest\n",
            "a job other than `verify` does not run on ubuntu-latest",
        ),
        (verify, &writing, "a job sets its own permissions"),
        (
            "cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}",
            "cancel-in-progress: true",
            "a newer run cancels others than a pull request's or a branch's",
        ),
        (
            "-${{ github.event_name }}-",
            "-",
            "its concurrency group is not one for each event and branch",
        ),
        (
            "-${{ github.ref }}\n",
            "\n",
            "its concurrency group is not one for each event and branch",
        ),
        (
            "-${{ github.ref }}\n",
            "-${{ github.ref }}-${{ github.run_id }}\n",
            "its concurrency group is not one for each event and branch",
        ),
        (verify, &grouped, "a job has a concurrency group of its own"),
        (
            "concurrency:\n",
            "concurrency:\n  queue: max\n",
            "its concurrency has another key than `group` and `cancel-in-progress`",
        ),
        (
            "  contents: read\n",
            "  contents: read\n  actions: write\n",
            "it has more than read permission",
        ),
    ] {
        assert_eq!(
            text.matches(from).count(),
            1,
            "ci.yml does not hold once the text a broken copy is made from, so change it here: {from}"
        );
        assert_eq!(problems(&text.replacen(from, to, 1)), [problem], "{to}");
    }
}

/// The steps of the job `name` but the two of its build cache, which
/// `build_cache.rs` reads.
fn own_steps<'a>(name: &'a str, job: &'a Yaml) -> impl Iterator<Item = &'a Yaml> {
    let steps = job["steps"].as_vec().map_or(&[][..], Vec::as_slice);
    steps.iter().filter(move |step| !is_cache_step(name, step))
}

/// What is wrong with the two library jobs of the workflow `text`.
fn library_problems(text: &str) -> Vec<&'static str> {
    let workflow = &YamlLoader::load_from_str(text).unwrap()[0];
    let jobs = LIBRARY_JOBS.map(|name| &workflow["jobs"][name]);
    // With a job gone, its commands are gone too: this says why.
    if jobs.iter().any(|job| job.is_badvalue()) {
        return vec!["the library's feature sets are not in their two jobs"];
    }
    let steps = || {
        LIBRARY_JOBS
            .iter()
            .zip(jobs)
            .flat_map(|(name, job)| own_steps(name, job))
    };
    let mut problems = Vec::new();
    let mut commands: Vec<&str> = steps()
        .filter_map(|step| step["run"].as_str())
        .flat_map(str::lines)
        .collect();
    commands.sort_unstable();
    let mut expected = LIBRARY_COMMANDS;
    expected.sort_unstable();
    if commands != expected {
        problems.push("the library jobs do not run each command once between them");
    }
    // Such as `strategy`, or a step's `if`, `continue-on-error` or `shell`,
    // under which a command would not run or could fail unseen.
    let plain = jobs
        .iter()
        .all(|job| only_keys(job, &["name", "runs-on", "timeout-minutes", "steps"]))
        && steps().all(|step| {
            only_keys(step, &["name", "run"]) || only_keys(step, &["name", "uses", "with"])
        });
    if !plain {
        problems.push("a library job or one of its steps has another key");
    }
    problems
}

#[test]
fn the_library_jobs_run_every_command_once_between_them() {
    let text = read(".github/workflows/ci.yml");
    assert_eq!(library_problems(&text), Vec::<&str>::new());
    // Each rule finds a copy broken in that way, and nothing else in it.
    let gone = "the library's feature sets are not in their two jobs";
    let command = "the library jobs do not run each command once between them";
    let key = "a library job or one of its steps has another key";
    let cli = "        run: cargo test --locked -p rssig --no-default-features --features cli\n";
    let retrieval = "        run: cargo test --locked -p rssig-engine --no-default-features --features retrieval\n";
    let forgiven = cli.replace('\n', " || true\n");
    let twice = format!(
        "{retrieval}      - name: Again\n{}",
        retrieval.replace("retrieval", "verify")
    );
    let skipped = format!("        if: false\n{retrieval}");
    let name = "    name: Library features and no_std\n";
    let empty_matrix = format!("{name}    strategy: {{matrix: {{part: []}}}}\n");
    for (from, to, problem) in [
        ("  library-features:\n", "  library:\n", gone),
        ("  verification-features:\n", "  verification:\n", gone),
        (
            "          cargo test --locked -p rssig-engine --no-default-features --features appx\n",
            "",
            command,
        ),
        (cli, forgiven.as_str(), command),
        (retrieval, &twice, command),
        (retrieval, &skipped, key),
        (name, &empty_matrix, key),
    ] {
        assert_eq!(text.matches(from).count(), 1, "not once in ci.yml: {from}");
        assert_eq!(
            library_problems(&text.replacen(from, to, 1)),
            [problem],
            "{to}"
        );
    }
}

/// The jobs that share the passes of `make lint` and run side by side.
#[cfg(unix)]
const LINT_JOBS: [&str; 2] = ["lint", "lint-sets"];

/// The one command a lint job runs that is no part of `make lint`: Clippy for
/// macOS, whose target only CI installs.
#[cfg(unix)]
const MACOS_CLIPPY: &str =
    "cargo clippy --locked --target aarch64-apple-darwin --all-targets -- -D warnings";

/// The commands `make <targets>` runs, in order of their text. A dry run
/// prints the recursive `make` lines too, which the target's own does not.
#[cfg(unix)]
fn make_commands(targets: &[&str]) -> Vec<String> {
    let mut commands: Vec<String> = targets
        .iter()
        .flat_map(|target| crate::cycle::dry_run(target))
        .filter(|line| !line.contains("--no-print-directory"))
        .collect();
    commands.sort_unstable();
    commands
}

/// What is wrong with the two lint jobs of the workflow `text`.
#[cfg(unix)]
fn lint_problems(text: &str) -> Vec<&'static str> {
    let workflow = &YamlLoader::load_from_str(text).unwrap()[0];
    let jobs = LINT_JOBS.map(|name| &workflow["jobs"][name]);
    if jobs.iter().any(|job| job.is_badvalue()) {
        return vec!["the passes of `make lint` are not in their two jobs"];
    }
    let steps = || {
        LINT_JOBS
            .iter()
            .zip(jobs)
            .flat_map(|(name, job)| own_steps(name, job))
    };
    let mut problems = Vec::new();
    let (made, others): (Vec<&str>, Vec<&str>) = steps()
        .filter_map(|step| step["run"].as_str())
        .partition(|run| run.starts_with("make "));
    if others != [MACOS_CLIPPY] {
        problems.push("a lint job runs something else than a pass or Clippy for macOS");
    }
    // One target a step, so that a pass is a step with its own time, and a
    // name alone, so that nothing after it hides a failure.
    let targets: Vec<&str> = made.iter().map(|run| &run["make ".len()..]).collect();
    let name = |target: &&str| target.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
    if !targets.iter().all(name) {
        problems.push("a step of a lint job is not `make` with one target");
    } else if make_commands(&targets) != make_commands(&["lint"]) {
        problems.push("the lint jobs do not run each command of `make lint` once between them");
    }
    let color = YamlLoader::load_from_str("CARGO_TERM_COLOR: always").unwrap();
    // As in the library jobs; and the Makefile takes `CARGO`, and more, from
    // the environment.
    let plain = workflow["env"].is_badvalue()
        && jobs.iter().all(|job| {
            only_keys(job, &["name", "runs-on", "timeout-minutes", "env", "steps"])
                && job["env"] == color[0]
        })
        && steps().all(|step| {
            only_keys(step, &["name", "run"]) || only_keys(step, &["name", "uses", "with"])
        });
    if !plain {
        problems.push("a lint job or one of its steps has another key");
    }
    problems
}

#[test]
#[cfg(unix)]
fn the_lint_jobs_run_every_pass_of_make_lint_once_between_them() {
    let text = read(".github/workflows/ci.yml");
    assert_eq!(lint_problems(&text), Vec::<&str>::new());
    // Each pass is found missing, and found in both jobs or twice in one.
    let once = "the lint jobs do not run each command of `make lint` once between them";
    let passes: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("        run: make ") && line.contains("lint"))
        .collect();
    assert!(passes.len() > 2, "{passes:?}");
    let first = "        run: make fuzz-lint\n";
    let last = "        run: make lint-doc\n";
    for pass in &passes {
        let pass = format!("{pass}\n");
        assert_eq!(text.matches(&pass).count(), 1, "not once in ci.yml: {pass}");
        // Left out, by a target that runs nothing of `make lint`.
        let gone = text.replacen(&pass, "        run: make build\n", 1);
        assert_eq!(lint_problems(&gone), [once], "{pass}");
        for beside in [first, last] {
            let twice = format!("{beside}      - name: Again\n{pass}");
            let broken = text.replacen(beside, &twice, 1);
            assert_eq!(lint_problems(&broken), [once], "{pass}");
        }
    }
    // Each other rule finds a copy broken in that way, and nothing else in it.
    let key = "a lint job or one of its steps has another key";
    let target = "a step of a lint job is not `make` with one target";
    let macos = format!("        run: {MACOS_CLIPPY}\n");
    let forgiven = last.replace('\n', " || true\n");
    let skipped = format!("{last}        if: github.event_name == 'push'\n");
    let unseen = format!("{last}        continue-on-error: true\n");
    let name = "    name: Lint\n    runs-on: ubuntu-latest\n    timeout-minutes: 20\n    env:\n";
    let stubbed = format!("{name}      CARGO: \"true\"\n");
    for (from, to, problem) in [
        (
            "  lint-sets:\n",
            "  sets:\n",
            "the passes of `make lint` are not in their two jobs",
        ),
        (last, forgiven.as_str(), target),
        (last, "        run: make lint-doc CARGO=true\n", target),
        (last, &skipped, key),
        (last, &unseen, key),
        (name, &stubbed, key),
        ("\njobs:\n", "\nenv: {CARGO: \"true\"}\njobs:\n", key),
        (
            &macos,
            "        run: cargo fmt --check\n",
            "a lint job runs something else than a pass or Clippy for macOS",
        ),
    ] {
        assert_eq!(text.matches(from).count(), 1, "not once in ci.yml: {from}");
        assert_eq!(
            lint_problems(&text.replacen(from, to, 1)),
            [problem],
            "{to}"
        );
    }
}

/// What `msrv` builds: both packages, their tests, which compile the engine
/// with test-only features and so not as the first does, and then the engine without
/// std under each feature set CI type-checks for that target.
const MSRV_COMMANDS: [&str; 5] = [
    "cargo build --locked",
    "cargo test --locked --no-run",
    "cargo build --locked -p rssig-engine --lib --no-default-features --target thumbv7em-none-eabi",
    "cargo build --locked -p rssig-engine --lib --no-default-features --features xml --target thumbv7em-none-eabi",
    "cargo build --locked -p rssig-engine --lib --no-default-features --features verify-core --target thumbv7em-none-eabi",
];

/// The release a `rust-version` names: of two parts, that is `x.y.0`.
fn release(declared: &str) -> String {
    match declared.split('.').count() {
        2 => format!("{declared}.0"),
        _ => declared.to_owned(),
    }
}

/// What is wrong with the job `msrv` of the workflow `text`, for packages
/// that declare the `rust-version` `declared`.
fn msrv_job_problems(text: &str, declared: &str) -> Vec<&'static str> {
    let workflow = &YamlLoader::load_from_str(text).unwrap()[0];
    let job = &workflow["jobs"]["msrv"];
    if job.is_badvalue() {
        return vec!["there is no `msrv` job"];
    }
    let mut problems = Vec::new();
    if job["name"].as_str() != Some(&format!("MSRV ({declared})")) {
        problems.push("the name of `msrv` does not give the declared version");
    }
    let steps: Vec<&Yaml> = own_steps("msrv", job).collect();
    // The checkout first and the toolchain second, so that every command
    // after them runs on it, on the head's own files.
    let uses = |at: usize, action: &str| {
        steps
            .get(at)
            .and_then(|step| step["uses"].as_str())
            .is_some_and(|uses| uses.starts_with(action))
    };
    if !(uses(0, "actions/checkout@")
        && steps[0]["with"].is_badvalue()
        && uses(1, "dtolnay/rust-toolchain@"))
    {
        problems.push("`msrv` does not check out and then install its toolchain");
        return problems;
    }
    let with = &steps[1]["with"];
    if with["toolchain"].as_str() != Some(&release(declared)) {
        problems.push("`msrv` does not install the declared `rust-version`");
    }
    if with["targets"].as_str() != Some("thumbv7em-none-eabi") {
        problems.push("`msrv` does not install the target without std");
    }
    let mut commands: Vec<&str> = steps[2..]
        .iter()
        .filter_map(|step| step["run"].as_str())
        .flat_map(str::lines)
        .collect();
    commands.sort_unstable();
    let mut expected = MSRV_COMMANDS;
    expected.sort_unstable();
    if commands != expected {
        problems.push("`msrv` does not run each of its builds once");
    }
    let color = YamlLoader::load_from_str("CARGO_TERM_COLOR: always").unwrap();
    // As in the lint jobs: no key or variable under which a build would not
    // run, would use another toolchain or could fail unseen. `defaults` would
    // give every step a shell of its own.
    let plain = workflow["env"].is_badvalue()
        && workflow["defaults"].is_badvalue()
        && only_keys(job, &["name", "runs-on", "timeout-minutes", "env", "steps"])
        && job["env"] == color[0]
        && with.as_hash().is_some_and(|with| with.len() == 2)
        && steps[..2]
            .iter()
            .all(|step| only_keys(step, &["name", "uses", "with"]))
        && steps[2..]
            .iter()
            .all(|step| only_keys(step, &["name", "run"]));
    if !plain {
        problems.push("`msrv` or one of its steps has another key");
    }
    problems
}

#[test]
fn the_msrv_job_builds_on_the_declared_rust_version() {
    let text = read(".github/workflows/ci.yml");
    let declared = env!("CARGO_PKG_RUST_VERSION");
    assert_eq!(msrv_job_problems(&text, declared), Vec::<&str>::new());
    // Such a file would take the installed toolchain's place.
    for file in ["rust-toolchain", "rust-toolchain.toml"] {
        assert!(!root().join(file).exists(), "{file}");
    }
    // Each rule finds a copy broken in that way, and nothing else in it.
    let version = "`msrv` does not install the declared `rust-version`";
    let name = "the name of `msrv` does not give the declared version";
    // No package declares 0.1.
    assert_eq!(msrv_job_problems(&text, "0.1"), [name, version]);
    let order = "`msrv` does not check out and then install its toolchain";
    let builds = "`msrv` does not run each of its builds once";
    let key = "`msrv` or one of its steps has another key";
    // Cut at the job's name, so the first of each text after it is its own.
    let (before, job) = text.split_at(text.find("\n  msrv:\n").unwrap());
    let toolchain = format!("toolchain: \"{}\"\n", release(declared));
    let target = "          targets: thumbv7em-none-eabi\n";
    let tests = "        run: cargo test --locked --no-run\n";
    let product = "        run: cargo build --locked\n";
    let xml = "          cargo build --locked -p rssig-engine --lib --no-default-features --features xml --target thumbv7em-none-eabi\n";
    let checkout = "      - uses: actions/checkout@";
    let other = format!("      - run: rustup default stable\n{checkout}");
    let referred = "\n        with: {ref: main}\n      - name: Install the MSRV";
    let install = "\n      - name: Install the MSRV";
    let forgiven = tests.replace('\n', " || true\n");
    let skipped = format!("{tests}        if: false\n");
    let overridden = "CARGO_TERM_COLOR: always\n      RUSTUP_TOOLCHAIN: stable\n";
    let components = format!("{target}          components: clippy\n");
    let named = format!("    name: MSRV ({declared})\n");
    let matrix = format!("{named}    strategy: {{matrix: {{part: []}}}}\n");
    let installed = "      - name: Install the MSRV toolchain and a target without std\n";
    let unmet = format!("{installed}        if: false\n");
    for (from, to, problem) in [
        ("actions/checkout@", "actions/upload-artifact@", order),
        ("dtolnay/rust-toolchain@", "actions/upload-artifact@", order),
        (named.as_str(), matrix.as_str(), key),
        (installed, &unmet, key),
        (toolchain.as_str(), "toolchain: stable\n", version),
        (
            target,
            "          targets: thumbv6m-none-eabi\n",
            "`msrv` does not install the target without std",
        ),
        (tests, "        run: cargo build --locked\n", builds),
        (tests, &forgiven, builds),
        (product, tests, builds),
        (xml, "", builds),
        (xml, &format!("{xml}{xml}"), builds),
        (checkout, &other, order),
        (install, referred, order),
        (tests, &skipped, key),
        ("CARGO_TERM_COLOR: always\n", overridden, key),
        (target, &components, key),
    ] {
        assert!(job.contains(from), "not in `msrv`: {from}");
        let broken = format!("{before}{}", job.replacen(from, to, 1));
        assert_eq!(msrv_job_problems(&broken, declared), [problem], "{to}");
    }
    for more in [
        "env: {CARGO: \"true\"}",
        "defaults: {run: {shell: \"true {0}\"}}",
    ] {
        let stubbed = text.replacen("\njobs:\n", &format!("\n{more}\njobs:\n"), 1);
        assert_eq!(msrv_job_problems(&stubbed, declared), [key], "{more}");
    }
    // A raise that moves the job with it passes, with two parts or three.
    for (raised, installed) in [("9.8", "9.8.0"), ("9.8.7", "9.8.7")] {
        let moved = text
            .replacen(
                &format!("MSRV ({declared})"),
                &format!("MSRV ({raised})"),
                1,
            )
            .replacen(&toolchain, &format!("toolchain: \"{installed}\"\n"), 1);
        assert_eq!(msrv_job_problems(&moved, raised), Vec::<&str>::new());
    }
    let gone = text.replacen("\n  msrv:\n", "\n  oldest:\n", 1);
    assert_eq!(
        msrv_job_problems(&gone, declared),
        ["there is no `msrv` job"]
    );
}

/// What `verify` runs on each of its runners, in this order: the tests, then
/// the release program with its stdout closed, which must exit 2.
const VERIFY_RUNS: [&str; 2] = [
    "cargo test --locked",
    "cargo build --release --locked\n\
     status=0\n\
     target/release/rssig --version >&- || status=$?\n\
     echo \"rssig --version >&- exited $status\"\n\
     test \"$status\" -eq 2\n",
];

/// What is wrong with the job `verify` of the workflow `text`: `problems`
/// reads where it runs, this what it runs.
fn verify_job_problems(text: &str) -> Vec<&'static str> {
    let workflow = &YamlLoader::load_from_str(text).unwrap()[0];
    let job = &workflow["jobs"]["verify"];
    let steps: Vec<&Yaml> = own_steps("verify", job).collect();
    let mut problems = Vec::new();
    let runs: Vec<&str> = steps
        .iter()
        .filter_map(|step| step["run"].as_str())
        .collect();
    if runs != VERIFY_RUNS {
        problems.push("`verify` does not run the tests and then the closed stdout check");
    }
    // The checkout first, of the head's own files, and the toolchain second:
    // what comes after them is commands alone.
    let uses = |at: usize, action: &str| {
        steps
            .get(at)
            .and_then(|step| step["uses"].as_str())
            .is_some_and(|uses| uses.starts_with(action))
    };
    if !(uses(0, "actions/checkout@")
        && steps[0]["with"].is_badvalue()
        && uses(1, "dtolnay/rust-toolchain@"))
    {
        problems.push("`verify` does not check out and then install its toolchain");
        return problems;
    }
    let color = YamlLoader::load_from_str("CARGO_TERM_COLOR: always").unwrap();
    // As in the lint jobs: no key or variable under which a command would not
    // run, would run in another shell or could fail unseen.
    let plain = workflow["env"].is_badvalue()
        && workflow["defaults"].is_badvalue()
        && only_keys(
            job,
            &[
                "name",
                "runs-on",
                "timeout-minutes",
                "strategy",
                "env",
                "steps",
            ],
        )
        && job["env"] == color[0]
        && steps[..2]
            .iter()
            .all(|step| only_keys(step, &["name", "uses", "with"]))
        && steps[2..]
            .iter()
            .all(|step| only_keys(step, &["name", "run"]));
    if !plain {
        problems.push("`verify` or one of its steps has another key");
    }
    problems
}

#[test]
fn the_verify_job_runs_the_release_program_with_stdout_closed() {
    let text = read(".github/workflows/ci.yml");
    assert_eq!(verify_job_problems(&text), Vec::<&str>::new());
    let runs = "`verify` does not run the tests and then the closed stdout check";
    let key = "`verify` or one of its steps has another key";
    // Cut at the job's name, so the first of each text after it is its own.
    let (before, job) = text.split_at(text.find("\n  verify:\n").unwrap());
    let closed = "target/release/rssig --version >&- || status=$?\n";
    let expected = "          test \"$status\" -eq 2\n";
    let tests = "        run: cargo test --locked\n";
    let check = "      - name: Check that the release program notices a closed stdout\n";
    let skipped = format!("{check}        if: matrix.os == 'ubuntu-latest'\n");
    let forgiven = format!("{check}        continue-on-error: true\n");
    let shell = format!("{check}        shell: \"true {{0}}\"\n");
    let overridden = "CARGO_TERM_COLOR: always\n      CARGO_PROFILE_RELEASE_LTO: \"off\"\n";
    let named = "    name: Verify (${{ matrix.os }})\n";
    let defaults = format!("{named}    defaults: {{run: {{shell: \"true {{0}}\"}}}}\n");
    let order = "`verify` does not check out and then install its toolchain";
    let install = "\n      - name: Install Rust\n";
    let referred = format!("\n        with: {{ref: main}}{install}");
    let added = format!("      - uses: actions/upload-artifact@v4\n{check}");
    let unmet = "      - name: Install Rust\n        if: false\n";
    for (from, to, problem) in [
        ("      - name: Install Rust\n", unmet, key),
        ("actions/checkout@", "actions/upload-artifact@", order),
        ("dtolnay/rust-toolchain@", "actions/upload-artifact@", order),
        (install, referred.as_str(), order),
        (check, &added, key),
        (named, &defaults, key),
        (
            closed,
            "target/release/rssig --version || status=$?\n",
            runs,
        ),
        (
            closed,
            "target/debug/rssig --version >&- || status=$?\n",
            runs,
        ),
        (expected, "          test \"$status\" -ne 101\n", runs),
        (
            "cargo build --release --locked\n",
            "cargo build --locked\n",
            runs,
        ),
        (tests, "        run: \"true\"\n", runs),
        (check, &skipped, key),
        (check, &forgiven, key),
        (check, &shell, key),
        ("CARGO_TERM_COLOR: always\n", overridden, key),
    ] {
        assert!(job.contains(from), "not in `verify`: {from}");
        let broken = format!("{before}{}", job.replacen(from, to, 1));
        assert_eq!(verify_job_problems(&broken), [problem], "{to}");
    }
    for more in [
        "env: {CARGO: \"true\"}",
        "defaults: {run: {shell: \"true {0}\"}}",
    ] {
        let stubbed = text.replacen("\njobs:\n", &format!("\n{more}\njobs:\n"), 1);
        assert_eq!(verify_job_problems(&stubbed), [key], "{more}");
    }
}

/// The table that has `cargo test` compile every package outside the workspace
/// optimised.
const TEST_DEPENDENCIES: &str = r#"[profile.test.package."*"]"#;

/// What is wrong with the profiles of the workspace manifest `text`. A profile
/// is found by its name in any line outside a comment, however TOML spells the
/// key, an escape aside (`"prof\u0069le"` is not found), so the manifest writes
/// the word `profile` in no other place.
fn profile_problems(text: &str) -> Vec<&'static str> {
    let lines: Vec<&str> = text
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty())
        .collect();
    let settings: Vec<&str> = lines
        .iter()
        .copied()
        .skip_while(|line| *line != TEST_DEPENDENCIES)
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .collect();
    let mut problems = Vec::new();
    if settings != ["opt-level = 2"] {
        problems.push("`cargo test` does not compile the dependencies with `opt-level = 2` alone");
    }
    // On `dev` the same table slows CI's lint job and `make package-check`: in
    // one run the packaged build of `rssig` took 122 s and not 39 s and, on a
    // slower runner, the tests of `make lint-decoders` 191 s and not 87 s (run
    // 51411569343, BUILD-T051). Clippy and `cargo doc` compile
    // build scripts and procedural macros optimised then, and `cargo
    // package`'s build of `rssig` and the builds of `make lint-decoders` every
    // dependency, for no gain. A `[profile.test]` could optimise the two
    // packages' own code, which the coverage counts read as it is written.
    if lines.iter().any(|line| {
        line.contains("profile") && ![TEST_DEPENDENCIES, "[profile.release]"].contains(line)
    }) {
        problems.push("a profile but `release` and the tests' dependencies is set");
    }
    problems
}

/// That `make lint-decoders` takes the setting back is
/// `lint_checks_the_compiled_decoders_of_names` in `cycle.rs`.
#[test]
fn only_cargo_test_compiles_the_dependencies_optimised() {
    let text = read("Cargo.toml");
    assert_eq!(profile_problems(&text), Vec::<&str>::new());
    // Each rule finds a copy broken in that way, and nothing else in it.
    let unoptimised = "`cargo test` does not compile the dependencies with `opt-level = 2` alone";
    let another = "a profile but `release` and the tests' dependencies is set";
    let table = format!("{TEST_DEPENDENCIES}\nopt-level = 2\n");
    let less = format!("{TEST_DEPENDENCIES}\nopt-level = 1\n");
    let unchecked = format!("{table}overflow-checks = false\n");
    let dev = format!("{table}\n[profile.dev.package.\"*\"]\nopt-level = 2\n");
    let dotted = format!("{table}\n[profile]\ndev.package.\"*\".opt-level = 2\n");
    let spaced = format!("{table}\n[ profile.dev ]\nopt-level = 1\n");
    let own = format!("[profile.test]\nopt-level = 1\n\n{table}");
    for (to, problem) in [
        ("", unoptimised),
        (less.as_str(), unoptimised),
        (&unchecked, unoptimised),
        (&dev, another),
        (&dotted, another),
        (&spaced, another),
        (&own, another),
    ] {
        assert_eq!(text.matches(&table).count(), 1, "not once in Cargo.toml");
        assert_eq!(
            profile_problems(&text.replacen(&table, to, 1)),
            [problem],
            "{to}"
        );
    }
    // A key before the first table, where TOML reads it from the root.
    let root_key = format!("profile.dev.opt-level = 1\n{text}");
    assert_eq!(profile_problems(&root_key), [another]);
}
