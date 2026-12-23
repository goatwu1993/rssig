//! BUILD-T040: what starts `.github/workflows/ci.yml` and where its jobs run.
//! No push or pull request tests on macOS, so a schedule or a start by hand
//! that is lost would leave macOS untested with every check green.

use yaml_rust2::{Yaml, YamlLoader};

use crate::tasks::read;

/// The runners of the `verify` job. It is compared as text: GitHub alone
/// evaluates it.
const RUNNERS: &str = "${{ fromJSON((github.event_name == 'schedule' || \
     github.event_name == 'workflow_dispatch') && '[\"ubuntu-latest\", \"macos-latest\"]' \
     || '[\"ubuntu-latest\"]') }}";

/// The group whose runs wait for or cancel each other, compared as text too.
const GROUP: &str = "rust-${{ github.workflow }}-${{ github.event_name }}-${{ github.ref }}";

/// When a newer run cancels an older one of its group, compared as text too.
const CANCELS: &str = "${{ github.ref != 'refs/heads/main' }}";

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
