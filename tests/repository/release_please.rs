//! BUILD-T076: release-please writes the version, the changelog and the tag
//! (docs/release.md, "Release checklist"). What it would miss is silent until
//! a release: a place of the version it is not told of, a title type with no
//! group, whose commits it leaves out, or a permission it lacks.

use crate::tasks::read;
use serde_json::Value;
use yaml_rust2::{Yaml, YamlLoader};

const START: &str = "<!-- x-release-please-start-version -->";
const END: &str = "<!-- x-release-please-end -->";

fn json(path: &str) -> Value {
    serde_json::from_str(&read(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The version `name` has in a lockfile's text.
fn locked(lock: &str, name: &str) -> Option<String> {
    let entry = lock.split_once(&format!("name = \"{name}\"\nversion = \""))?;
    entry.1.split('"').next().map(str::to_owned)
}

/// Each line of a document that gives a version of one of the two packages,
/// with whether it stands between the markers.
fn examples(text: &str) -> Vec<(&str, bool)> {
    let mut inside = false;
    let mut found = Vec::new();
    for line in text.lines() {
        match line {
            START => inside = true,
            END => inside = false,
            _ if ["rssig = ", "rssig-engine = "]
                .iter()
                .any(|name| line.contains(name))
                && line.contains('"') =>
            {
                found.push((line, inside));
            }
            _ => {}
        }
    }
    found
}

#[test]
fn every_place_of_the_version_is_one_release_please_writes() {
    let config = json("release-please-config.json");
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(json(".release-please-manifest.json")["."], version);
    assert_eq!(config["release-type"], "rust");
    assert_eq!(config["include-component-in-tag"], false, "a tag is v0.4.0");

    // Its Rust release type writes both manifests and `Cargo.lock`.
    let quoted = format!("version = \"{version}\"");
    assert!(read("engine/Cargo.toml").contains(&format!("\n{quoted}\n")));
    assert!(read("Cargo.toml").contains(&format!("path = \"engine\", {quoted}")));

    // Every other file it is told of: a name alone, whose lines between the
    // markers it writes, or a path into the file.
    let files = config["packages"]["."]["extra-files"].as_array().unwrap();
    let path_into = |file: &str| {
        files
            .iter()
            .find(|entry| entry["path"] == file)
            .and_then(|entry| entry["jsonpath"].as_str())
            .unwrap_or_else(|| panic!("release-please-config.json names no path into {file}"))
    };
    for file in [
        "fuzz/Cargo.lock",
        "limbo/Cargo.lock",
        "pkits/Cargo.lock",
        "references/Cargo.lock",
    ] {
        let lock = read(file);
        for name in ["rssig", "rssig-engine"] {
            let told = path_into(file).contains(&format!("@.name.value=='{name}'"));
            let has = locked(&lock, name);
            assert_eq!(told, has.is_some(), "{file}: {name}");
            assert!(has.is_none_or(|has| has == version), "{file}: {name}");
        }
    }
    assert_eq!(
        path_into("tests/cases.json"),
        "$.cases[?(@.id=='cli-015-version')].expect.stdout_contains[0]"
    );

    let mut documents = vec!["README.md".to_owned()];
    for entry in std::fs::read_dir(crate::tasks::root().join("docs")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if name.ends_with(".md") {
            documents.push(format!("docs/{name}"));
        }
    }
    let mut with_examples = Vec::new();
    for document in documents {
        let text = read(&document);
        let examples = examples(&text);
        for (line, inside) in &examples {
            assert!(inside, "{document}: not between the markers: {line}");
            assert!(line.contains(&quoted), "{document}: {line}");
        }
        if !examples.is_empty() {
            with_examples.push(document);
        }
    }
    with_examples.sort();
    let mut told: Vec<&str> = files.iter().filter_map(Value::as_str).collect();
    told.sort_unstable();
    assert_eq!(told, with_examples);
}

#[test]
fn an_example_outside_the_markers_is_found() {
    let text = format!("{START}\nrssig = \"1\"\n{END}\nrssig-engine = {{ version = \"1\" }}\n");
    let found: Vec<bool> = examples(&text).iter().map(|(_, inside)| *inside).collect();
    assert_eq!(found, [true, false]);
}

#[test]
fn every_title_type_has_its_group_in_the_changelog() {
    let config = json("release-please-config.json");
    // Commits past the depth, 500 by default, are left out without a word.
    assert_eq!(config["commit-search-depth"], 5000);
    let sections = config["changelog-sections"].as_array().unwrap();
    let groups: Vec<(&str, &str)> = sections
        .iter()
        .map(|entry| {
            assert!(entry.get("hidden").is_none(), "{entry}");
            let text = |key: &str| entry[key].as_str().unwrap();
            (text("type"), text("section"))
        })
        .collect();
    let script = read("scripts/pr-check.sh");
    let types = script
        .split_once("title_form='^(")
        .and_then(|(_, rest)| rest.split_once(')'))
        .expect("pr-check.sh lists the types of a title")
        .0;
    let expected: Vec<(&str, &str)> = types
        .split('|')
        .map(|title| match title {
            "feat" => (title, "Features"),
            "fix" => (title, "Fixes"),
            _ => (title, "Others"),
        })
        .collect();
    assert_eq!(groups, expected);
    // The release's own title is one of them.
    let title = config["pull-request-title-pattern"].as_str().unwrap();
    let kind = title.split_once(": ").unwrap().0;
    assert!(types.split('|').any(|t| t == kind), "{title}");
}

#[test]
fn the_workflow_runs_as_the_bot_on_main_alone() {
    let text = read(".github/workflows/release-please.yml");
    let workflow = YamlLoader::load_from_str(&text).unwrap().remove(0);
    let yaml = |text: &str| YamlLoader::load_from_str(text).unwrap().remove(0);
    assert_eq!(
        workflow["on"],
        yaml("push:\n  branches: [main]\nworkflow_dispatch:")
    );
    assert_eq!(workflow["permissions"], yaml("{}"));
    let jobs = workflow["jobs"].as_hash().unwrap();
    assert_eq!(jobs.len(), 1, "no other job has its permissions");
    let job = &workflow["jobs"]["release-please"];
    assert_eq!(job["if"].as_str(), Some("github.ref == 'refs/heads/main'"));
    assert_eq!(
        job["permissions"],
        yaml("contents: write\nissues: write\npull-requests: write")
    );
    let steps: &Vec<Yaml> = job["steps"].as_vec().unwrap();
    assert_eq!(steps.len(), 1, "nothing else runs with its permissions");
    // `build_cache.rs` holds its commit.
    let action = steps[0]["uses"].as_str().unwrap();
    assert!(action.starts_with("googleapis/release-please-action@"));
    assert_eq!(
        steps[0]["with"],
        yaml(
            "token: ${{ secrets.GITHUB_TOKEN }}\n\
             config-file: release-please-config.json\n\
             manifest-file: .release-please-manifest.json"
        )
    );
}

/// A section written by hand would stand beside the one release-please writes
/// of the same commits.
#[test]
fn the_changelog_has_no_section_by_hand_after_0_3_0() {
    let changelog = read("CHANGELOG.md");
    let by_hand: Vec<&str> = changelog
        .lines()
        .filter(|line| line.starts_with("## ") && !line.starts_with("## ["))
        .collect();
    assert_eq!(
        by_hand,
        [
            "## 0.3.0 — 2026-12-15",
            "## 0.2.0 — 2026-12-03",
            "## Baseline"
        ]
    );
}
