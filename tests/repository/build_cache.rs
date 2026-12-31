//! BUILD-T052: the build cache of CI's jobs. Only a push to main saves one,
//! so no pull request can put anything into what others restore; a job
//! restores the cache of its exact inputs or none; and nothing built from the
//! repository's own code is in one, so every job compiles its own checkout's.
//! BUILD-T058: every outside action a workflow uses is at its pinned commit.

use std::collections::BTreeSet;

use yaml_rust2::{Yaml, YamlEmitter, YamlLoader};

use crate::tasks::{read, root};

const CI: &str = ".github/workflows/ci.yml";
const VERDICT: &str = ".github/workflows/verdict.yml";
const RESTORE: &str = ".github/actions/restore-build/action.yml";
const SAVE: &str = ".github/actions/save-build/action.yml";

/// When a job saves its cache, compared as text: GitHub alone evaluates it.
/// With no status function in it a failed job saves nothing.
const SAVES: &str = "github.event_name == 'push' && github.ref == 'refs/heads/main' \
     && steps.build.outputs.hit != 'true'";

fn yaml(text: &str) -> Yaml {
    YamlLoader::load_from_str(text).unwrap().remove(0)
}

/// The step that restores the cache of `job`. It may fail and the job goes on.
fn restore_step(job: &str) -> Yaml {
    yaml(&format!(
        "{{name: Restore the build cache, id: build, continue-on-error: true, \
         uses: ./.github/actions/restore-build, with: {{job: {job}}}}}"
    ))
}

/// The step that saves the cache a job's restore step named.
fn save_step() -> Yaml {
    yaml(&format!(
        "{{name: Save the build cache, if: \"{SAVES}\", continue-on-error: true, \
         uses: ./.github/actions/save-build, \
         with: {{key: \"${{{{ steps.build.outputs.key }}}}\"}}}}"
    ))
}

/// Whether two mappings hold the same keys and values, in any order.
fn same(one: &Yaml, other: &Yaml) -> bool {
    match (one.as_hash(), other.as_hash()) {
        (Some(one), Some(other)) => {
            one.len() == other.len()
                && one
                    .iter()
                    .all(|(key, value)| other.get(key).is_some_and(|other| same(value, other)))
        }
        _ => one == other,
    }
}

/// Whether `step` is one of the two cache steps of `job`, whole.
pub(crate) fn is_cache_step(job: &str, step: &Yaml) -> bool {
    same(step, &restore_step(job)) || same(step, &save_step())
}

/// Whether `step` installs the toolchain, which the cache's name holds.
fn installs_rust(step: &Yaml) -> bool {
    step["uses"]
        .as_str()
        .is_some_and(|uses| uses.starts_with("dtolnay/rust-toolchain@"))
}

/// What is wrong with the cache steps of the jobs of `ci.yml`, given as `text`.
fn job_problems(text: &str) -> Vec<String> {
    let workflow = yaml(text);
    let mut problems = Vec::new();
    for (name, job) in workflow["jobs"].as_hash().unwrap() {
        let name = name.as_str().unwrap();
        let steps = job["steps"].as_vec().unwrap();
        let installs = steps.iter().position(installs_rust);
        if !installs
            .and_then(|at| steps.get(at + 1))
            .is_some_and(|step| same(step, &restore_step(name)))
        {
            problems.push(format!(
                "`{name}` does not restore its cache right after Rust is installed"
            ));
        }
        if !steps.last().is_some_and(|step| same(step, &save_step())) {
            problems.push(format!(
                "`{name}` does not end with the save of a push to main"
            ));
        }
        let caches = steps
            .iter()
            .filter(|step| {
                step["uses"]
                    .as_str()
                    .is_some_and(|uses| uses.contains("cache") || uses.starts_with("./"))
            })
            .count();
        if caches != 2 {
            problems.push(format!("`{name}` has {caches} cache steps, not 2"));
        }
    }
    problems
}

#[test]
fn every_job_restores_its_cache_and_a_push_to_main_alone_saves_it() {
    let text = read(CI);
    assert_eq!(job_problems(&text), Vec::<String>::new());
    // Each rule finds a copy broken in that way.
    let restore = "with:\n          job: coverage\n";
    let last = text.rfind("      - name: Save the build cache\n").unwrap();
    let (before, save) = text.split_at(last);
    let changed = |from: &str, to: &str| {
        assert_eq!(save.matches(from).count(), 1, "{from}");
        format!("{before}{}", save.replacen(from, to, 1))
    };
    let named = text.replacen(restore, "with:\n          job: verify\n", 1);
    let late = "`coverage` does not restore its cache right after Rust is installed";
    let ends = "`coverage` does not end with the save of a push to main";
    assert_ne!(named, text);
    for (broken, expected) in [
        (named, &[late][..]),
        (
            before.to_owned(),
            &[ends, "`coverage` has 1 cache steps, not 2"],
        ),
        (changed("github.event_name == 'push' && ", ""), &[ends]),
        (changed("github.ref == 'refs/heads/main' && ", ""), &[ends]),
        (changed("if: ", "if: always() && "), &[ends]),
        (changed("        continue-on-error: true\n", ""), &[ends]),
        (
            format!(
                "{text}      - uses: actions/cache@v4\n        with: {{path: target, key: mine}}\n"
            ),
            &[ends, "`coverage` has 3 cache steps, not 2"],
        ),
    ] {
        assert_eq!(job_problems(&broken), expected);
    }
}

/// What is wrong with the cache steps of `verdict.yml`, which runs for pull
/// requests alone: it restores what `verify` saved, hands it to both sides
/// and saves nothing.
fn verdict_problems(text: &str) -> Vec<&'static str> {
    let workflow = yaml(text);
    let steps = workflow["jobs"]["verdict-report"]["steps"]
        .as_vec()
        .unwrap();
    let share = yaml(
        "{name: Give each side of the report the dependencies, continue-on-error: true, \
          run: scripts/build-cache.sh share}",
    );
    let mut problems = Vec::new();
    let installs = steps.iter().position(installs_rust);
    if !installs.is_some_and(|at| {
        steps
            .get(at + 1)
            .is_some_and(|step| same(step, &restore_step("verify")))
            && steps.get(at + 2).is_some_and(|step| same(step, &share))
    }) {
        problems.push("the report does not start from the cache of `verify`");
    }
    if text.contains("save-build") || text.contains("actions/cache") {
        problems.push("the report saves a cache");
    }
    problems
}

#[test]
fn the_verdict_report_restores_what_verify_saved_and_saves_nothing() {
    let text = read(VERDICT);
    assert_eq!(verdict_problems(&text), Vec::<&str>::new());
    let start = "the report does not start from the cache of `verify`";
    let share = "        run: scripts/build-cache.sh share\n";
    let save = "        uses: ./.github/actions/save-build\n        with: {key: mine}\n";
    let saving = format!("{share}      - name: Save the build cache\n{save}");
    for (from, to, problem) in [
        ("          job: verify\n", "          job: verdict\n", start),
        (share, "        run: \"true\"\n", start),
        (share, saving.as_str(), "the report saves a cache"),
    ] {
        assert_eq!(text.matches(from).count(), 1, "{from}");
        assert_eq!(verdict_problems(&text.replacen(from, to, 1)), [problem]);
    }
}

/// All of the two actions but their name, description and comments: a change to
/// either fails the test until it is made here too. `PATHS` and `PIN` stand for
/// what both share.
const RESTORES: &str = r#"
inputs:
  job:
    description: The job of ci.yml whose cache is restored
    required: true
outputs:
  key:
    description: The cache's name, for the save
    value: ${{ steps.key.outputs.key }}
  hit:
    description: "`true` when the cache was restored whole"
    value: ${{ steps.restore.outputs.cache-hit }}
runs:
  using: composite
  steps:
    - name: Name the cache
      id: key
      shell: bash
      env:
        JOB: ${{ inputs.job }}
      run: |
        key=$(scripts/build-cache.sh key "$JOB")
        echo "key=$key" >> "$GITHUB_OUTPUT"
    - name: Restore the dependencies
      id: restore
      continue-on-error: true
      uses: actions/cache/restore@PIN
      env:
        SEGMENT_DOWNLOAD_TIMEOUT_MINS: "2"
      with:
        path: PATHS
        key: ${{ steps.key.outputs.key }}
    - name: Keep nothing but whole dependencies
      if: always()
      shell: bash
      env:
        HIT: ${{ steps.restore.outputs.cache-hit }}
      run: scripts/build-cache.sh restored "$HIT"
"#;
const SAVES_BUILD: &str = r#"
inputs:
  key:
    description: The name restore-build gave the cache
    required: true
runs:
  using: composite
  steps:
    - name: Strip what the repository's own code left
      shell: bash
      run: scripts/build-cache.sh strip
    - name: Restore the fuzz corpus, so that GitHub does not evict it
      uses: actions/cache/restore@PIN
      with:
        path: fuzz/corpus
        key: fuzz-corpus-${{ github.run_id }}-${{ github.run_attempt }}
        restore-keys: fuzz-corpus-
    - name: Save the dependencies
      uses: actions/cache/save@PIN
      with:
        path: PATHS
        key: ${{ inputs.key }}
"#;

/// What a cache holds of Cargo's home, and the build folders.
const DOWNLOADS: &str = "~/.cargo/registry/index ~/.cargo/registry/cache ~/.cargo/git/db";
const FOLDERS: &str = "target fuzz/target limbo/target pkits/target references/target";
/// The commit of the cache action.
const PIN: &str = "0057852bfaa89a56745cba8c7296529d2fc39830";

/// The expected text of an action, with what stands in it filled in.
fn expected(text: &str) -> Yaml {
    let paths = format!("{DOWNLOADS} {FOLDERS} ").replace(' ', "\\n");
    yaml(
        &text
            .replace("PATHS", &format!("\"{paths}\""))
            .replace("PIN", PIN),
    )
}

/// Where the action `name` is not what is expected of it: every key of the
/// file, and every key of every step.
fn differences(name: &str, text: &str, expected: &Yaml) -> Vec<String> {
    let action = yaml(text);
    let keys = |of: &Yaml| -> BTreeSet<String> {
        of.as_hash()
            .into_iter()
            .flat_map(|hash| hash.keys())
            .map(|key| key.as_str().unwrap_or("?").to_owned())
            .collect()
    };
    let mut all = keys(expected);
    all.extend(["name".to_owned(), "description".to_owned()]);
    let mut problems = Vec::new();
    if keys(&action) != all {
        problems.push(format!("`{name}` has other keys"));
    }
    for key in ["inputs", "outputs"] {
        if !same(&action[key], &expected[key]) {
            problems.push(format!("`{name}` has other {key}"));
        }
    }
    let (runs, expected) = (&action["runs"], &expected["runs"]);
    if keys(runs) != keys(expected) || runs["using"] != expected["using"] {
        problems.push(format!("`{name}` runs otherwise"));
    }
    let steps = |runs: &Yaml| runs["steps"].as_vec().cloned().unwrap_or_default();
    let (steps, expected) = (steps(runs), steps(expected));
    if steps.len() != expected.len() {
        problems.push(format!("`{name}` has other steps"));
        return problems;
    }
    for (step, expected) in steps.iter().zip(&expected) {
        if !same(step, expected) {
            let step = expected["name"].as_str().unwrap();
            problems.push(format!("`{name}` differs in \"{step}\""));
        }
    }
    problems
}

/// What is wrong with the two actions, whose text is given, with the `script`
/// they run and with `fuzz.yml`.
fn action_problems(restore: &str, save: &str, script: &str, fuzz: &str) -> Vec<String> {
    let saves = expected(SAVES_BUILD);
    let mut problems = differences("restore-build", restore, &expected(RESTORES));
    problems.extend(differences("save-build", save, &saves));
    let folders = script
        .lines()
        .find_map(|line| line.strip_prefix("folders=(")?.strip_suffix(')'));
    if folders != Some(FOLDERS) {
        problems.push("the script strips other build folders than the actions list".to_owned());
    }
    // The step of fuzz.yml that restores the corpus, by the same path and names
    // or GitHub finds no cache, for real and not as a lookup. If the step fails
    // nothing is saved; but the cache action only warns of a failed download,
    // and then the save goes on.
    let corpus = &saves["runs"]["steps"][1];
    let fuzz = yaml(fuzz);
    let restored = fuzz["jobs"]["fuzz"]["steps"].as_vec().and_then(|steps| {
        steps
            .iter()
            .find(|step| step["with"]["restore-keys"].as_str() == Some("fuzz-corpus-"))
    });
    if !restored
        .is_some_and(|step| step["uses"] == corpus["uses"] && same(&step["with"], &corpus["with"]))
    {
        problems.push("fuzz.yml restores the corpus otherwise than a save".to_owned());
    }
    problems
}

#[test]
fn a_cache_is_whole_stripped_and_restored_by_its_exact_name_alone() {
    let (restore, save) = (read(RESTORE), read(SAVE));
    let (script, fuzz) = (
        read("scripts/build-cache.sh"),
        read(".github/workflows/fuzz.yml"),
    );
    assert_eq!(
        action_problems(&restore, &save, &script, &fuzz),
        Vec::<String>::new()
    );
    let names = "`restore-build` differs in \"Name the cache\"";
    let restores = "`restore-build` differs in \"Restore the dependencies\"";
    let keeps = "`restore-build` differs in \"Keep nothing but whole dependencies\"";
    let told = "`restore-build` has other outputs";
    let strips = "`save-build` differs in \"Strip what the repository's own code left\"";
    let corpus = "`save-build` differs in \
         \"Restore the fuzz corpus, so that GitHub does not evict it\"";
    let saves = "`save-build` differs in \"Save the dependencies\"";
    // Every step of both actions, broken: at `from`, after `at`.
    let broken = |text: &str, at: &str, from: &str, to: &str| {
        let (before, after) = text.split_at(text.find(at).unwrap_or_else(|| panic!("no {at}")));
        assert!(after.contains(from), "{from}");
        format!("{before}{}", after.replacen(from, to, 1))
    };
    let key = "        key: ${{ steps.key.outputs.key }}\n";
    let fallback = format!("{key}        restore-keys: build-\n");
    let git = "          ~/.cargo/git/db\n";
    for (at, from, to, problem) in [
        (
            "Name the",
            "$(scripts/build-cache.sh key \"$JOB\")",
            "build-$JOB",
            names,
        ),
        ("Restore the dep", key, &fallback, restores),
        (
            "Restore the dep",
            key,
            "        key: build-${{ inputs.job }}\n",
            restores,
        ),
        ("Restore the dep", git, "", restores),
        ("Restore the dep", "restore@", "restore@0", restores),
        (
            "Restore the dep",
            "      continue-on-error: true\n",
            "",
            restores,
        ),
        ("Keep nothing", "      if: always()\n", "", keeps),
        ("Keep nothing", "shell: bash", "shell: \"true {0}\"", keeps),
        (
            "Keep nothing",
            " restored \"$HIT\"",
            " restored true",
            keeps,
        ),
        (
            "outputs:",
            "${{ steps.restore.outputs.cache-hit }}",
            "\"true\"",
            told,
        ),
        (
            "runs:",
            "using: composite",
            "using: node24",
            "`restore-build` runs otherwise",
        ),
        (
            "runs:",
            "runs:",
            "env: {A: b}\nruns:",
            "`restore-build` has other keys",
        ),
    ] {
        let restore = broken(&restore, at, from, to);
        assert_eq!(action_problems(&restore, &save, &script, &fuzz), [problem]);
    }
    let strip = "      run: scripts/build-cache.sh strip\n";
    let path = "        path: fuzz/corpus\n";
    for (at, from, to, problem) in [
        ("Strip", strip, "      run: \"true\"\n", strips),
        ("Strip", strip, &format!("      if: false\n{strip}"), strips),
        (
            "Restore the fuzz",
            path,
            "        path: ./fuzz/corpus\n",
            corpus,
        ),
        (
            "Restore the fuzz",
            path,
            &format!("{path}        lookup-only: true\n"),
            corpus,
        ),
        (
            "Restore the fuzz",
            "        restore-keys: fuzz-corpus-\n",
            "",
            corpus,
        ),
        (
            "Restore the fuzz",
            "      with:\n",
            "      continue-on-error: true\n      with:\n",
            corpus,
        ),
        (
            "Save the dep",
            "      uses:",
            "      if: always()\n      uses:",
            saves,
        ),
        ("Save the dep", git, "", saves),
        (
            "runs:",
            "    - name: Save",
            "    - run: \"true\"\n    - name: Save",
            "`save-build` has other steps",
        ),
    ] {
        let save = broken(&save, at, from, to);
        assert_eq!(action_problems(&restore, &save, &script, &fuzz), [problem]);
    }
    // The same path more in both, which GitHub would accept.
    for more in [
        "          ~/.cargo/registry/src\n",
        "          other/target\n",
    ] {
        let more = format!("{git}{more}");
        let restore = broken(&restore, "Restore the dep", git, &more);
        let save = broken(&save, "Save the dep", git, &more);
        assert_eq!(
            action_problems(&restore, &save, &script, &fuzz),
            [restores, saves]
        );
    }
    let script = broken(&script, "folders=(", " references/target)", ")");
    let fuzz = broken(
        &fuzz,
        "Restore the acc",
        "path: fuzz/corpus",
        "path: fuzz/seeds",
    );
    assert_eq!(
        action_problems(&restore, &save, &script, &fuzz),
        [
            "the script strips other build folders than the actions list",
            "fuzz.yml restores the corpus otherwise than a save"
        ]
    );
}

/// The outside actions that save no cache, each at the one commit the workflows
/// use it at, and read there for that (2026-12-24; release-please 2026-12-31). One that is added or moved
/// here is read first, and asked first (AGENTS.md, "Ask the owner first").
const NO_CACHE: [(&str, &str); 5] = [
    (
        "actions/checkout",
        "11d5960a326750d5838078e36cf38b85af677262",
    ),
    (
        "actions/upload-artifact",
        "ea165f8d65b6e75b540449e92b4886f43607fa02",
    ),
    (
        "dtolnay/rust-toolchain",
        "b725eda525362e7cf34af9a7243cac1e3f01a7ec",
    ),
    (
        "googleapis/release-please-action",
        "5c625bfb5d1ff62eadeeb3772007f7f66fdcf071",
    ),
    (
        "taiki-e/install-action",
        "1e29709c0ec63babbe8f266397a465f29a825f91",
    ),
];

/// The steps of `limbo.yml` that use the cache action, whole: the corpus alone.
const LIMBO: &str = r#"
- name: Restore the corpus
  id: corpus
  uses: actions/cache/restore@PIN
  with:
    path: target/limbo/limbo-${{ steps.pin.outputs.commit }}.json
    key: limbo-corpus-${{ steps.pin.outputs.commit }}
- name: Save the corpus
  if: always() && steps.corpus.outputs.cache-hit != 'true' && hashFiles(format('target/limbo/limbo-{0}.json', steps.pin.outputs.commit)) != ''
  uses: actions/cache/save@PIN
  with:
    path: target/limbo/limbo-${{ steps.pin.outputs.commit }}.json
    key: limbo-corpus-${{ steps.pin.outputs.commit }}
"#;

/// Those of `pkits.yml`, as [`LIMBO`].
const PKITS: &str = r#"
- name: Restore the corpus
  id: corpus
  uses: actions/cache/restore@PIN
  with:
    path: target/pkits/corpus-${{ steps.pin.outputs.commit }}
    key: pkits-corpus-${{ steps.pin.outputs.commit }}
- name: Save the corpus
  if: always() && steps.corpus.outputs.cache-hit != 'true' && hashFiles(format('target/pkits/corpus-{0}/**', steps.pin.outputs.commit)) != ''
  uses: actions/cache/save@PIN
  with:
    path: target/pkits/corpus-${{ steps.pin.outputs.commit }}
    key: pkits-corpus-${{ steps.pin.outputs.commit }}
"#;

/// What is wrong with the use of caches in the workflow `file`, given as
/// `text`: `ci.yml` alone saves a build cache, and each use of the two actions
/// is one of the steps above, whole. Every other action is one of [`NO_CACHE`]
/// at its commit or, whole and in order, a step that keeps the fuzz, the
/// limbo or the PKITS corpus.
fn use_problems(file: &str, text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let mut saves = 0;
    let corpora = match file {
        "fuzz.yml" => crate::fuzz_workflow::cache_steps(PIN),
        "limbo.yml" => yaml(&LIMBO.replace("PIN", PIN)).into_vec().unwrap(),
        "pkits.yml" => yaml(&PKITS.replace("PIN", PIN)).into_vec().unwrap(),
        _ => Vec::new(),
    };
    let mut corpora = corpora.iter();
    let workflow = yaml(text);
    for (job, body) in workflow["jobs"].as_hash().unwrap() {
        // Another workflow could use a cache, or save one, unseen here.
        if !body["uses"].is_badvalue() {
            problems.push(format!("`{file}` calls another workflow"));
        }
        // The verdict report, and what else runs, has no cache of its own.
        let restored = match file {
            "ci.yml" => job.as_str().unwrap(),
            _ => "verify",
        };
        for step in body["steps"].as_vec().into_iter().flatten() {
            let Some(uses) = step["uses"].as_str() else {
                continue;
            };
            if uses.starts_with("./") {
                let save = same(step, &save_step());
                saves += usize::from(save);
                if !save && !same(step, &restore_step(restored)) {
                    problems.push(format!("`{file}` uses `{uses}` otherwise"));
                }
                continue;
            }
            let (action, commit) = uses.split_once('@').unwrap_or((uses, ""));
            if let Some((_, pin)) = NO_CACHE.iter().find(|(name, _)| *name == action) {
                if commit != *pin {
                    problems.push(format!("`{file}` uses `{uses}`, not commit {pin}"));
                }
            } else if !corpora.next().is_some_and(|corpus| same(step, corpus)) {
                problems.push(format!("`{file}` may cache more than a corpus: `{uses}`"));
            }
        }
    }
    if corpora.next().is_some() {
        problems.push(format!("`{file}` does not keep its corpus"));
    }
    // Read as text too, so that no other way to name the action is missed.
    if text.matches("save-build").count() != saves || (file != "ci.yml" && saves != 0) {
        problems.push(format!("`{file}` saves a build cache"));
    }
    problems
}

/// A workflow that keeps the pinned corpus of a harness, broken in each way:
/// `corpus` is what it may keep, `target` the harness's build folder.
fn a_broken_corpus_workflow_is_refused(file: &str, corpus: &str, target: &str) {
    let text = read(&format!(".github/workflows/{file}"));
    let run = "      - name: Run the harness\n";
    assert_eq!(text.matches(run).count(), 1);
    let saves = &*format!("`{file}` saves a build cache");
    let whole = "{name: Save the build cache, continue-on-error: true, \
         uses: ./.github/actions/save-build, with: {key: \"${{ steps.build.outputs.key }}\"}, \
         if: \"SAVES\"}"
        .replace("SAVES", SAVES);
    for (step, expected) in [
        (
            "{uses: ./.github/actions/save-build, with: {key: mine}}",
            &[
                &format!("`{file}` uses `./.github/actions/save-build` otherwise"),
                saves,
            ][..],
        ),
        (&whole, &[saves]),
        ("{run: ./.github/actions/save-build}", &[saves]),
        (
            "{uses: ./.github/actions/restore-build, with: {job: lint}}",
            &[&format!(
                "`{file}` uses `./.github/actions/restore-build` otherwise"
            )],
        ),
    ] {
        let broken = text.replacen(run, &format!("      - {step}\n{run}"), 1);
        assert_eq!(use_problems(file, &broken), expected);
    }
    let path = &format!("          path: {corpus}\n");
    let more = &format!(
        "          path: |\n            {corpus}\n            {target}\n            target\n"
    );
    let caches =
        |part: &str| format!("`{file}` may cache more than a corpus: `actions/cache/{part}@{PIN}`");
    assert_eq!(text.matches(path).count(), 2);
    assert_eq!(
        use_problems(file, &text.replace(path, more)),
        [caches("restore"), caches("save")]
    );
    let always = "if: always() && steps.corpus";
    assert_eq!(text.matches(always).count(), 1);
    assert_eq!(
        use_problems(file, &text.replace(always, "if: steps.corpus")),
        [caches("save")]
    );
    let end = text.find("      - name: Save the corpus\n").unwrap();
    assert_eq!(
        use_problems(file, &text[..end]),
        [format!("`{file}` does not keep its corpus")]
    );
    let called = format!("{text}  more:\n    uses: ./.github/workflows/other.yml\n");
    assert_eq!(
        use_problems(file, &called),
        [format!("`{file}` calls another workflow")]
    );
}

#[test]
fn no_workflow_but_ci_saves_a_build_cache() {
    let listed = |dir: &str| -> BTreeSet<String> {
        let dir = std::fs::read_dir(root().join(dir)).unwrap();
        dir.map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    };
    // Another action could use these two.
    assert_eq!(
        listed(".github/actions"),
        BTreeSet::from(["restore-build".to_owned(), "save-build".to_owned()])
    );
    let files = listed(".github/workflows");
    for file in ["ci.yml", "limbo.yml", "pkits.yml"] {
        assert!(files.contains(file), "{file}");
    }
    for file in &files {
        let text = read(&format!(".github/workflows/{file}"));
        assert_eq!(use_problems(file, &text), Vec::<String>::new());
    }

    a_broken_corpus_workflow_is_refused(
        "limbo.yml",
        "target/limbo/limbo-${{ steps.pin.outputs.commit }}.json",
        "limbo/target",
    );
    a_broken_corpus_workflow_is_refused(
        "pkits.yml",
        "target/pkits/corpus-${{ steps.pin.outputs.commit }}",
        "pkits/target",
    );
    // Any other action, whether or not its name says that it caches.
    for uses in [
        "Swatinem/rust-cache@v2",
        "actions-rust-lang/setup-rust-toolchain@v1",
    ] {
        let checkout = "      - uses: actions/checkout@";
        for file in [
            "ci.yml",
            "fuzz.yml",
            "limbo.yml",
            "pkits.yml",
            "verdict.yml",
        ] {
            let text = read(&format!(".github/workflows/{file}"));
            let last = text.rfind(checkout).unwrap();
            let (before, after) = text.split_at(last);
            let broken = format!("{before}      - uses: {uses}\n{after}");
            let problem = format!("`{file}` may cache more than a corpus: `{uses}`");
            assert_eq!(use_problems(file, &broken)[0], problem);
        }
    }
}

/// Each use of an outside action in each workflow, moved alone: in the parsed
/// file, so that no way to write a use is missed.
#[test]
fn every_outside_action_is_used_at_its_pinned_commit() {
    let emitted = |workflow: &Yaml| {
        let mut text = String::new();
        YamlEmitter::new(&mut text).dump(workflow).unwrap();
        text
    };
    let mut moved = BTreeSet::new();
    for entry in std::fs::read_dir(root().join(".github/workflows")).unwrap() {
        let file = entry.unwrap().file_name().into_string().unwrap();
        let workflow = yaml(&read(&format!(".github/workflows/{file}")));
        // Printed again unchanged it has no problem, so each below is the move's.
        assert_eq!(
            use_problems(&file, &emitted(&workflow)),
            Vec::<String>::new()
        );
        for (job, body) in workflow["jobs"].as_hash().unwrap() {
            for (at, step) in body["steps"].as_vec().unwrap().iter().enumerate() {
                let Some(uses) = step["uses"].as_str().filter(|uses| !uses.starts_with("./"))
                else {
                    continue;
                };
                let (action, commit) = uses.split_once('@').unwrap();
                let pin = NO_CACHE.iter().find(|(name, _)| *name == action);
                // Another commit, a tag, the commit cut short, and none.
                let other = format!("@{}", "0".repeat(40));
                let short = format!("@{}", &commit[..7]);
                for to in [other.as_str(), "@v4", &short, ""] {
                    let to = format!("{action}{to}");
                    let problem = match pin {
                        Some((_, pin)) => format!("`{file}` uses `{to}`, not commit {pin}"),
                        None => format!("`{file}` may cache more than a corpus: `{to}`"),
                    };
                    let mut broken = workflow.clone();
                    let mut within = &mut broken;
                    for key in [&Yaml::String("jobs".to_owned()), job] {
                        within = within.as_mut_hash().unwrap().get_mut(key).unwrap();
                    }
                    let steps = within.as_mut_hash().unwrap();
                    let steps = steps.get_mut(&Yaml::String("steps".to_owned())).unwrap();
                    let step = steps.as_mut_vec().unwrap()[at].as_mut_hash().unwrap();
                    *step.get_mut(&Yaml::String("uses".to_owned())).unwrap() = Yaml::String(to);
                    assert_eq!(use_problems(&file, &emitted(&broken)), [problem]);
                }
                moved.insert(action.to_owned());
            }
        }
    }
    // It is no pass over nothing: each action is found, the cache's two too,
    // and none is listed that no workflow uses.
    let listed = NO_CACHE.iter().map(|(name, _)| *name);
    let caches = ["actions/cache/restore", "actions/cache/save"];
    let expected: BTreeSet<String> = listed.chain(caches).map(str::to_owned).collect();
    assert_eq!(moved, expected);
}

#[cfg(unix)]
mod the_script {
    use std::{
        path::{Path, PathBuf},
        process::Command,
    };

    use super::{BTreeSet, read, root};
    use crate::tasks::scratch_path;

    /// A copy of what the script reads, in a repository of its own, with
    /// stand-ins for the compiler and Cargo.
    fn copy(name: &str) -> PathBuf {
        let dir = scratch_path(&format!("build-cache-{name}"));
        for file in [
            "scripts/build-cache.sh",
            "scripts/lint-doc-tests.sh",
            "scripts/package-check.sh",
            "scripts/package-features.txt",
            "Cargo.toml",
            "Cargo.lock",
            "engine/Cargo.toml",
            "fuzz/Cargo.toml",
            "fuzz/Cargo.lock",
            "limbo/Cargo.toml",
            "limbo/Cargo.lock",
            "pkits/Cargo.toml",
            "pkits/Cargo.lock",
            "references/Cargo.toml",
            "references/Cargo.lock",
            "Makefile",
            super::CI,
            super::RESTORE,
            super::SAVE,
        ] {
            let to = dir.join(file);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::copy(root().join(file), &to).unwrap();
        }
        for (tool, says) in [
            ("rustc", "rustc 1.0.0\nrelease: 1.0.0"),
            ("cargo", "cargo 1.0.0"),
        ] {
            stand_in(&dir, tool, says);
        }
        git(&dir, &["init", "-q"]);
        dir
    }

    fn stand_in(dir: &Path, tool: &str, says: &str) {
        let path = dir.join("bin").join(tool);
        crate::stand_in(&path, &format!("#!/bin/sh\nprintf '%s\\n' '{says}'\n"));
    }

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .status()
            .expect("git runs");
        assert!(status.success(), "git {args:?}");
    }

    /// The script in `dir` with `args`, with the stand-ins first on `PATH`,
    /// `dir/home` as Cargo's home and no variable of the caller's but those.
    fn run(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> (bool, String) {
        let path = std::env::var_os("PATH").expect("PATH is set");
        let path = std::iter::once(dir.join("bin")).chain(std::env::split_paths(&path));
        let output = Command::new("bash")
            .arg(dir.join("scripts/build-cache.sh"))
            .args(args)
            .current_dir(std::env::temp_dir())
            .env_clear()
            .env("PATH", std::env::join_paths(path).unwrap())
            .env("CARGO_HOME", dir.join("home"))
            .envs(env.iter().copied())
            .output()
            .expect("bash runs");
        (
            output.status.success(),
            String::from_utf8(output.stdout).unwrap().trim().to_owned(),
        )
    }

    fn key(dir: &Path, job: &str, env: &[(&str, &str)]) -> String {
        git(dir, &["add", "-A", "--", ":!bin", ":!home"]);
        let (ok, key) = run(dir, &["key", job], env);
        assert!(ok, "{key}");
        assert_eq!(key.lines().count(), 1, "{key}");
        key
    }

    /// Every input changes the name, and nothing else does.
    #[test]
    fn a_changed_input_names_another_cache() {
        let dir = copy("key");
        let _remove = crate::Scratch(&dir);
        let first = key(&dir, "lint", &[]);
        assert!(first.starts_with("build-lint-"), "{first}");
        assert!(first.contains("-rustc-1.0.0-"), "{first}");
        assert_eq!(key(&dir, "lint", &[]), first);
        // The same but for how Cargo prints, so `verdict.yml`, which sets no
        // colour, names the cache of `verify`.
        assert_eq!(key(&dir, "lint", &[("CARGO_TERM_COLOR", "always")]), first);
        std::fs::write(dir.join("README.md"), "text\n").unwrap();
        assert_eq!(key(&dir, "lint", &[]), first);

        let mut names = BTreeSet::from([first.clone(), key(&dir, "verify", &[])]);
        assert_eq!(names.len(), 2, "the job");
        for variable in [
            ("ImageOS", "ubuntu99"),
            ("RUSTFLAGS", "-Copt-level=1"),
            ("CARGO_PROFILE_TEST_OPT_LEVEL", "1"),
            ("CARGO_ENCODED_RUSTFLAGS", "-g"),
        ] {
            assert!(names.insert(key(&dir, "lint", &[variable])), "{variable:?}");
        }
        for tool in ["rustc", "cargo"] {
            let says = std::fs::read_to_string(dir.join("bin").join(tool)).unwrap();
            // The release alone is not the compiler: a commit is enough.
            stand_in(&dir, tool, "1.0.0 (another)\nrelease: 1.0.0");
            assert!(names.insert(key(&dir, "lint", &[])), "{tool}");
            crate::stand_in(&dir.join("bin").join(tool), &says);
        }
        assert_eq!(key(&dir, "lint", &[]), first);
        // Each file, changed or new.
        for file in [
            "Cargo.toml",
            "Cargo.lock",
            "engine/Cargo.toml",
            "fuzz/Cargo.toml",
            "fuzz/Cargo.lock",
            "limbo/Cargo.toml",
            "limbo/Cargo.lock",
            "pkits/Cargo.toml",
            "pkits/Cargo.lock",
            "references/Cargo.toml",
            "references/Cargo.lock",
            "Makefile",
            "scripts/build-cache.sh",
            "scripts/lint-doc-tests.sh",
            "scripts/package-check.sh",
            "scripts/package-features.txt",
            super::CI,
            super::RESTORE,
            super::SAVE,
            ".cargo/config.toml",
            "rust-toolchain.toml",
            "rust-toolchain",
            "other/Cargo.lock",
        ] {
            let path = dir.join(file);
            let before = std::fs::read_to_string(&path).ok();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let after = format!("{}# more\n", before.clone().unwrap_or_default());
            std::fs::write(&path, after).unwrap();
            assert!(names.insert(key(&dir, "lint", &[])), "{file}");
            match before {
                Some(text) => std::fs::write(&path, text).unwrap(),
                None => std::fs::remove_file(&path).unwrap(),
            }
        }
        assert_eq!(key(&dir, "lint", &[]), first);
        // A compiler that cannot be asked names no cache.
        crate::stand_in(&dir.join("bin/rustc"), "#!/bin/sh\nexit 1\n");
        assert!(!run(&dir, &["key", "lint"], &[]).0);
    }

    /// What Cargo leaves of the package `package`, whose crate is `krate`.
    fn built(profile: &Path, package: &str, krate: &str) -> Vec<PathBuf> {
        let unit = profile
            .join("build")
            .join(package)
            .join(format!("{krate}-hash"));
        let files = vec![
            unit.join("fingerprint").join(format!("lib-{krate}")),
            unit.join("out").join(format!("lib{krate}-hash.rlib")),
            unit.join("run/stdout"),
        ];
        for file in &files {
            write(file);
        }
        files
    }

    fn write(file: &Path) {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, "x").unwrap();
    }

    /// The files under `dir`, in order.
    fn files(dir: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(dir).into_iter().flatten() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                found.extend(files(&path));
            } else {
                found.push(path);
            }
        }
        found.sort();
        found
    }

    /// Every build folder of a job, our own packages' and test targets' output
    /// among what a registry's packages left; and what of it stays.
    fn fill(dir: &Path) -> Vec<PathBuf> {
        let mut external = Vec::new();
        for profile in [
            "target/debug",
            "target/release",
            "target/thumbv7em-none-eabi/debug",
            "target/llvm-cov-target/debug",
            "target/lint-doc-tests/1/target/debug",
            "fuzz/target/debug",
            "limbo/target/debug",
            "pkits/target/debug",
            "references/target/debug",
        ] {
            let profile = dir.join(profile);
            // The crate of the second has another name than its package.
            external.extend(built(&profile, "serde", "serde"));
            external.extend(built(&profile, "rustls-webpki", "webpki"));
            for (package, krate) in [
                ("rssig", "rssig"),
                ("rssig-engine", "rssig_engine"),
                ("rssig", "spec"),
                ("rssig-fuzz", "parse_cms"),
                ("rssig-limbo", "rssig_limbo"),
                ("rssig-pkits", "rssig_pkits"),
                ("rssig-references", "rssig_references"),
                // In no lockfile: a package not known is not kept.
                ("unlisted", "unlisted"),
            ] {
                built(&profile, package, krate);
            }
            for other in [
                "rssig",
                "librssig.rlib",
                "incremental/rssig-1/s/dep-graph.bin",
                "examples/one",
                // Of an external package, but with no fingerprint, or not
                // where Cargo builds.
                "build/serde/other/out/libserde.rlib",
                "other/serde/one/fingerprint/lib-serde",
                // As Cargo 1.97 leaves it.
                ".fingerprint/serde-0123456789abcdef/lib-serde",
                "deps/libserde-0123456789abcdef.rlib",
            ] {
                write(&profile.join(other));
            }
        }
        for other in [
            "target/doc/rssig/index.html",
            "target/tmp/scratch",
            "target/.rustc_info.json",
            "target/package/rssig-0.3.0/src/lib.rs",
            "target/lint-doc-tests/1/tree/src/lib.rs",
            // Left by a strip that was stopped.
            "target.kept/debug/build/rssig/one/fingerprint/lib-rssig",
        ] {
            write(&dir.join(other));
        }
        external.sort();
        external
    }

    fn built_files(dir: &Path) -> Vec<PathBuf> {
        let mut all: Vec<PathBuf> = [
            "target",
            "fuzz/target",
            "limbo/target",
            "pkits/target",
            "references/target",
        ]
        .iter()
        .flat_map(|folder| files(&dir.join(folder)))
        .collect();
        all.sort();
        all
    }

    /// The proof that a pull request's checks compile its own code: whatever
    /// a cache holds, no fingerprint and no file of a package without a
    /// registry is left, before a save and after a restore alike.
    #[test]
    fn nothing_built_from_our_own_code_is_kept() {
        let dir = copy("strip");
        let _remove = crate::Scratch(&dir);
        for args in [&["strip"][..], &["restored", "true"]] {
            let external = fill(&dir);
            assert!(run(&dir, args, &[]).0, "{args:?}");
            assert_eq!(built_files(&dir), external, "{args:?}");
        }
        // Without the lockfiles no package is known to be external.
        std::fs::remove_file(dir.join("limbo/Cargo.lock")).unwrap();
        assert!(!run(&dir, &["strip"], &[]).0);
        // ... and a restored copy that cannot be stripped is removed.
        assert!(run(&dir, &["restored", "true"], &[]).0);
        assert_eq!(built_files(&dir), Vec::<PathBuf>::new());
    }

    /// The Cargo that runs the tests.
    fn cargo() -> std::ffi::OsString {
        std::env::var_os("CARGO").unwrap_or("cargo".into())
    }

    /// Its major and minor version.
    fn cargo_version() -> (u32, u32) {
        let output = Command::new(cargo()).arg("-V").output();
        let says = String::from_utf8(output.expect("cargo runs").stdout).unwrap();
        let mut numbers = says
            .strip_prefix("cargo ")
            .unwrap_or_default()
            .split('.')
            .map_while(|number| number.parse().ok());
        match (numbers.next(), numbers.next()) {
            (Some(major), Some(minor)) => (major, minor),
            _ => panic!("no version in `{says}`"),
        }
    }

    /// `cargo check` in `dir`, by the Cargo that runs the tests, without a
    /// setting of the caller's but where its toolchain and downloads are: the
    /// tests were built with `anyhow`, so it is among them.
    fn check(dir: &Path) -> (bool, String) {
        let mut command = Command::new(cargo());
        command
            .args(["check", "--offline", "--color", "never"])
            .current_dir(dir)
            .env_clear();
        for name in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
        ] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        let output = command.output().expect("cargo runs");
        (
            output.status.success(),
            String::from_utf8(output.stderr).unwrap(),
        )
    }

    /// The same with what Cargo itself builds, not a folder made here. Cargo
    /// takes a source that is older than what was built from it for unchanged,
    /// so with our own output in the copy the changed file would pass.
    #[test]
    fn cargo_compiles_our_own_code_after_a_strip_and_no_dependency() {
        let dir = copy("cargo");
        let _remove = crate::Scratch(&dir);
        let lock = read("Cargo.lock");
        let anyhow = lock
            .split("[[package]]\n")
            .find(|package| package.starts_with("name = \"anyhow\"\n"))
            .expect("anyhow is locked");
        let own = "name = \"own\"\nversion = \"0.1.0\"\n";
        std::fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\n{own}edition = \"2024\"\n\n[workspace]\n\n[dependencies]\nanyhow = \"1\"\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join("Cargo.lock"),
            format!("version = 4\n\n[[package]]\n{anyhow}\n[[package]]\n{own}dependencies = [\n \"anyhow\",\n]\n"),
        )
        .unwrap();
        let source = dir.join("src/lib.rs");
        std::fs::create_dir_all(source.parent().unwrap()).unwrap();
        std::fs::write(&source, "pub use anyhow::Error;\n").unwrap();
        let (ok, stderr) = check(&dir);
        assert!(ok, "{stderr}");
        assert!(stderr.contains("Checking own "), "{stderr}");
        // Where Cargo builds elsewhere, a strip leaves nothing. An older Cargo
        // may, in a session. CI's may not, or no job would have a cache and
        // every check would pass.
        let known = dir.join("target/debug/build/anyhow").is_dir();
        assert!(
            known || cargo_version() < (1, 100),
            "Cargo {:?} does not build where scripts/build-cache.sh looks: teach \
             `strip` the new folders",
            cargo_version()
        );

        std::fs::write(&source, "compile_error!(\"changed\");\n").unwrap();
        let file = std::fs::File::options().write(true).open(&source).unwrap();
        file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000))
            .unwrap();
        assert!(run(&dir, &["restored", "true"], &[]).0);
        let (ok, stderr) = check(&dir);
        assert!(!ok && stderr.contains("error: changed"), "{stderr}");
        assert_eq!(stderr.contains(" anyhow v"), !known, "{stderr}");
    }

    /// Anything but a whole restore leaves the job what it had without one:
    /// no build folder, and nothing of the registry.
    #[test]
    fn a_miss_or_half_a_restore_starts_from_nothing() {
        let dir = copy("miss");
        let _remove = crate::Scratch(&dir);
        for hit in ["", "false"] {
            fill(&dir);
            for file in [
                "registry/cache/i/a.crate",
                "registry/index/i/a",
                "git/db/a/HEAD",
            ] {
                let file = dir.join("home").join(file);
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(file, "half").unwrap();
            }
            std::fs::write(dir.join("home/config.toml"), "").unwrap();
            assert!(run(&dir, &["restored", hit], &[]).0);
            assert_eq!(built_files(&dir), Vec::<PathBuf>::new());
            assert_eq!(files(&dir.join("home")), [dir.join("home/config.toml")]);
        }
    }

    #[test]
    fn both_sides_of_the_verdict_report_get_the_dependencies() {
        let dir = copy("share");
        let _remove = crate::Scratch(&dir);
        // With nothing restored there is nothing to share.
        assert!(run(&dir, &["share"], &[]).0);
        assert!(!dir.join("target").exists());
        let external = built(&dir.join("target/debug"), "serde", "serde");
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        for file in &external {
            let file = std::fs::File::options().write(true).open(file).unwrap();
            file.set_modified(old).unwrap();
        }
        assert!(run(&dir, &["share"], &[]).0);
        for side in ["base", "head"] {
            let to = dir.join("target/verdict").join(format!("target-{side}"));
            assert!(
                read("scripts/verdict-report.sh").contains("CARGO_TARGET_DIR=\"$work/target-$1\""),
                "the report builds elsewhere"
            );
            for file in &external {
                let copy = to.join(file.strip_prefix(dir.join("target")).unwrap());
                let times =
                    [file, &copy].map(|file| std::fs::metadata(file).unwrap().modified().unwrap());
                // Cargo compares times, so the copy keeps them.
                assert_eq!(times[0], times[1], "{}", copy.display());
            }
        }
        // A copy that breaks off is removed and fails the step, which may.
        std::fs::remove_dir_all(dir.join("target/verdict")).unwrap();
        let half = "#!/bin/sh\nmkdir \"$3\"\necho half > \"$3/file\"\nexit 1\n";
        crate::stand_in(&dir.join("bin/cp"), half);
        assert!(!run(&dir, &["share"], &[]).0);
        assert_eq!(files(&dir.join("target/verdict")), Vec::<PathBuf>::new());
    }
}
