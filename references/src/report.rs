//! The references' answers beside rssig's verdicts, and the committed list.
use crate::cases::{Compared, Plan};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// A driver's answer to a job: `accept` or the step that refused it, and why.
type Answers = Vec<(String, String)>;

/// Who refuses and who accepts, in the order the list gives them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Direction {
    AcceptsAlone,
    AcceptsWithOne,
    RefusesAlone,
    RefusesWithOne,
}

impl Direction {
    pub const ALL: [Self; 4] = [
        Self::AcceptsAlone,
        Self::AcceptsWithOne,
        Self::RefusesAlone,
        Self::RefusesWithOne,
    ];

    /// The direction of a case that rssig accepts or refuses and `accepts` of
    /// the two references accept; none when all three agree.
    pub fn of(rssig: bool, accepts: usize) -> Option<Self> {
        match (rssig, accepts) {
            (true, 0) => Some(Self::AcceptsAlone),
            (true, 1) => Some(Self::AcceptsWithOne),
            (false, 2) => Some(Self::RefusesAlone),
            (false, 1) => Some(Self::RefusesWithOne),
            _ => None,
        }
    }

    /// The heading its lines stand under in the list.
    pub fn heading(self) -> &'static str {
        match self {
            Self::AcceptsAlone => "[rssig accepts, both refuse]",
            Self::AcceptsWithOne => "[rssig accepts, one refuses]",
            Self::RefusesAlone => "[rssig refuses, both accept]",
            Self::RefusesWithOne => "[rssig refuses, one accepts]",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Difference {
    pub id: String,
    pub decision: String,
    pub direction: Direction,
    /// rssig's, OpenSSL's and Bouncy Castle's verdict, as the list has them.
    pub verdicts: String,
    pub reasons: String,
}

/// Every job must have one answer: a driver that stopped or skipped one has
/// refused nothing.
fn answers(name: &str, text: &str, jobs: usize) -> Result<Answers, String> {
    const STEPS: [&str; 5] = ["accept", "signature", "path", "revocation", "usage"];
    let mut found: Vec<Option<(String, String)>> = vec![None; jobs];
    for line in text.lines() {
        let mut fields = line.splitn(3, '\t');
        let (number, step, reason) = (fields.next(), fields.next(), fields.next());
        let slot = number
            .and_then(|number| number.parse::<usize>().ok())
            .and_then(|number| found.get_mut(number));
        match (slot, step, reason) {
            (Some(slot @ None), Some(step), Some(reason)) if STEPS.contains(&step) => {
                *slot = Some((step.to_owned(), reason.to_owned()));
            }
            _ => {
                return Err(format!(
                    "{name}: no answer to a part, or a second one: {line:?}"
                ));
            }
        }
    }
    found
        .into_iter()
        .enumerate()
        .map(|(number, answer)| answer.ok_or_else(|| format!("{name}: no answer to part {number}")))
        .collect()
}

/// A reference's verdict on a case: the first refusal that decides it.
fn verdict(case: &Compared, answers: &Answers) -> (String, String) {
    let accepted = ("accept".to_owned(), "-".to_owned());
    for primary in &case.primaries {
        let signatures: Vec<Option<&(String, String)>> = primary
            .iter()
            .map(|jobs| {
                jobs.iter()
                    .map(|job| &answers[*job])
                    .find(|answer| answer.0 != "accept")
            })
            .collect();
        let verified = if case.any {
            signatures.iter().any(Option::is_none)
        } else {
            signatures.iter().all(Option::is_none)
        };
        if !verified && let Some(refusal) = signatures.into_iter().flatten().next() {
            return refusal.clone();
        }
    }
    accepted
}

pub fn compare(plan: &Plan, openssl: &str, bouncycastle: &str) -> Result<Vec<Difference>, String> {
    let openssl = answers("OpenSSL", openssl, plan.jobs.len())?;
    let bouncycastle = answers("Bouncy Castle", bouncycastle, plan.jobs.len())?;
    let mut found = Vec::new();
    for case in &plan.compared {
        let (first, second) = (verdict(case, &openssl), verdict(case, &bouncycastle));
        let accepts = [&first, &second]
            .iter()
            .filter(|verdict| verdict.0 == "accept")
            .count();
        let Some(direction) = Direction::of(case.rssig == "accept", accepts) else {
            continue;
        };
        found.push(Difference {
            id: case.id.clone(),
            decision: case.decision.clone(),
            direction,
            verdicts: format!("{} {} {}", case.rssig, first.0, second.0),
            reasons: format!("OpenSSL: {}; Bouncy Castle: {}", first.1, second.1),
        });
    }
    found.sort_by(|a, b| (a.direction, &a.id).cmp(&(b.direction, &b.id)));
    Ok(found)
}

pub fn totals(plan: &Plan, found: &[Difference]) -> String {
    let skipped: usize = plan.skipped.values().map(Vec::len).sum();
    let mut text = format!(
        "{} cases: {} compared, {skipped} that cannot be, {} differ",
        plan.compared.len() + skipped,
        plan.compared.len(),
        found.len()
    );
    for direction in Direction::ALL {
        let count = found
            .iter()
            .filter(|difference| difference.direction == direction)
            .count();
        let _ = write!(text, "\n  {count:4} {}", direction.heading());
    }
    for (reason, ids) in &plan.skipped {
        let _ = write!(text, "\n  {:4} not compared: {reason}", ids.len());
    }
    let _ = write!(
        text,
        "\n  {:4} compared with a signature that cannot be taken apart, refused or set aside by rssig",
        plan.lost.len()
    );
    text
}

pub fn summary(plan: &Plan, found: &[Difference]) -> String {
    let mut text = format!(
        "# rssig, OpenSSL and Bouncy Castle\n\n{}\n",
        totals(plan, found)
    );
    for difference in found {
        let _ = write!(
            text,
            "\n- `{}` ({}): {}. {}",
            difference.id, difference.decision, difference.verdicts, difference.reasons
        );
    }
    for (reason, ids) in &plan.skipped {
        let _ = write!(text, "\n\n## Not compared: {reason}\n\n{}", ids.join("\n"));
    }
    text.push_str("\n\n## A part not taken apart\n");
    for id in &plan.lost {
        let _ = write!(text, "\n{id}");
    }
    text.push('\n');
    text
}

/// The lines of the list: each case's verdicts and what explains them, by
/// the heading it stands under. A line that is none of these is a problem, as
/// is one out of the order of the IDs, which a merge can leave.
pub fn listed(list: &str) -> Result<BTreeMap<String, (Direction, String, String)>, String> {
    let mut found = BTreeMap::new();
    let mut under = None;
    let mut before = "";
    for line in list
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        if let Some(direction) = Direction::ALL
            .into_iter()
            .find(|direction| direction.heading() == line)
        {
            if under >= Some(direction) {
                return Err(format!("the list has {line} out of order"));
            }
            under = Some(direction);
            before = "";
            continue;
        }
        let fields: Vec<&str> = line.splitn(5, ' ').collect();
        let ([id, rssig, openssl, bouncycastle, why], Some(direction)) = (fields.as_slice(), under)
        else {
            return Err(format!("not a line of the list: {line}"));
        };
        let verdicts = format!("{rssig} {openssl} {bouncycastle}");
        if found
            .insert((*id).to_owned(), (direction, verdicts, (*why).to_owned()))
            .is_some()
        {
            return Err(format!("the list has {id} twice"));
        }
        if *id < before {
            return Err(format!("the list has {id} after {before}"));
        }
        before = id;
    }
    Ok(found)
}

/// Each way the run and the list disagree.
pub fn against(found: &[Difference], list: &str) -> Vec<String> {
    let mut listed = match listed(list) {
        Ok(listed) => listed,
        Err(problem) => return vec![problem],
    };
    let mut problems = Vec::new();
    for difference in found {
        let run = (difference.direction, difference.verdicts.as_str());
        match listed.remove(&difference.id) {
            Some((direction, verdicts, _)) if (direction, verdicts.as_str()) == run => {}
            Some((_, verdicts, _)) => problems.push(format!(
                "changed: {} is listed as {verdicts} and is {} {} ({})",
                difference.id,
                difference.direction.heading(),
                difference.verdicts,
                difference.reasons
            )),
            None => problems.push(format!(
                "not listed: {} {} {} {} ({})",
                difference.direction.heading(),
                difference.id,
                difference.verdicts,
                difference.decision,
                difference.reasons
            )),
        }
    }
    problems.extend(
        listed
            .keys()
            .map(|id| format!("no difference any more: {id}")),
    );
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cases::Job;

    /// One accepted case of two signatures, parts 0 and 1.
    fn plan(any: bool) -> Plan {
        let mut plan = Plan::default();
        plan.compared.push(Compared {
            id: "one".into(),
            decision: "CMS-001".into(),
            rssig: "accept".into(),
            primaries: vec![vec![vec![0], vec![1]]],
            any,
        });
        plan.jobs.extend([Job::default(), Job::default()]);
        plan
    }
    const GOOD: &str = "1\taccept\t-\n0\taccept\t-\n";
    const BAD: &str = "0\taccept\t-\n1\tpath\tno issuer\n";
    fn found(any: bool, openssl: &str, bouncycastle: &str) -> Vec<Difference> {
        compare(&plan(any), openssl, bouncycastle).unwrap()
    }

    #[test]
    fn one_refused_signature_refuses_a_file_that_needs_each() {
        let differs = found(false, GOOD, BAD);
        assert_eq!(differs.len(), 1);
        assert_eq!(differs[0].direction, Direction::AcceptsWithOne);
        assert_eq!(differs[0].verdicts, "accept accept path");
        assert_eq!(found(false, BAD, BAD)[0].direction, Direction::AcceptsAlone);
        assert!(found(true, GOOD, BAD).is_empty(), "either is enough");
        assert!(found(false, GOOD, GOOD).is_empty());
    }

    #[test]
    fn a_part_answered_twice_or_not_at_all_is_a_failure_of_the_run() {
        for answers in [
            "",
            "0\taccept\t-\n",
            "0\taccept\t-\n0\taccept\t-\n1\taccept\t-\n",
        ] {
            assert!(compare(&plan(false), GOOD, answers).is_err(), "{answers:?}");
            assert!(compare(&plan(false), answers, GOOD).is_err(), "{answers:?}");
        }
    }

    #[test]
    fn a_run_must_agree_with_every_line_of_the_list() {
        let run = found(false, GOOD, BAD);
        let heading = Direction::AcceptsWithOne.heading();
        let list = |line: &str| format!("# About.\n\n{heading}\n{line}\n");
        let line = "one accept accept path CMS-001 CMS-T001";
        assert_eq!(against(&run, &list(line)), Vec::<String>::new());
        for (list, problem) in [
            (list(""), "not listed: "),
            (list("one accept accept usage CMS-001"), "changed: one "),
            (
                list(line).replace(heading, Direction::AcceptsAlone.heading()),
                "changed: one ",
            ),
            (
                list(&format!("{line}\ntwo {}", &line[4..])),
                "no difference any more: two",
            ),
            (list(&format!("{line}\n{line}")), "the list has one twice"),
            (
                list(&format!("two{}\n{line}", &line[3..])),
                "the list has one after two",
            ),
            (list("one accept accept path"), "not a line of the list: "),
            (line.to_owned(), "not a line of the list: "),
        ] {
            let problems = against(&run, &list);
            assert_eq!(problems.len(), 1, "{list}: {problems:?}");
            assert!(problems[0].starts_with(problem), "{problems:?}");
        }
    }
}
