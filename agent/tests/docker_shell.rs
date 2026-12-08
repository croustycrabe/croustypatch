//! The Docker migration console through the real task runner: steps run in order as `sh -c`, the first failure stops
//! the run, and what is not valid is refused before anything runs.
mod support;

use croustypatch_common::model::TaskStatus;
use croustypatch_common::protocol::{check_shell_steps, CommandAction, ShellStep};
use uuid::Uuid;

fn step(title: &str, command: &str) -> ShellStep {
    ShellStep { title: title.into(), command: command.into() }
}

async fn run(steps: Vec<ShellStep>, dry: bool) -> (Vec<croustypatch_common::protocol::TaskUpdate>, tempfile::TempDir) {
    run_rb(steps, vec![], 0, dry).await
}

async fn run_rb(steps: Vec<ShellStep>, rollback: Vec<ShellStep>, rollback_from: usize, dry: bool) -> (Vec<croustypatch_common::protocol::TaskUpdate>, tempfile::TempDir) {
    let mut rig = support::rig_with(serde_json::json!({ "installed": [] }), dry);
    let task = Uuid::new_v4();
    rig.send(task, CommandAction::DockerShell { container: "docker:db".into(), steps, source: "manual".into(), rollback, rollback_from });
    let updates = rig.until_terminal(task, 60).await;
    (updates, rig.dir)
}

#[tokio::test]
async fn the_steps_run_in_order_and_each_one_is_logged() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("order.txt");
    let (u, _d) = run(vec![step("first", &format!("echo one > {}", f.display())), step("second", &format!("echo two >> {} && echo \"from sh: $0\"", f.display())), step("umask", "umask")], false).await;
    let last = u.last().unwrap();
    assert_eq!(last.status, TaskStatus::Succeeded, "{}", last.message);
    assert_eq!(last.message, "3 step(s) done");
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "one\ntwo\n");
    let log = last.log.join("\n");
    assert!(log.contains("── step 1/3: first") && log.contains("$ echo one") && log.contains("step 3 done"), "{log}");
    assert!(log.contains("0022"), "commands run with umask 022: {log}");
    assert!(u.iter().any(|x| x.status == TaskStatus::Running && x.message.contains("step 2/3 done")), "progress is reported after each step");
}

#[tokio::test]
async fn the_first_failure_stops_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("never");
    let (u, _d) = run(vec![step("backup", "echo ok"), step("break", "echo 'pg_dump: no such database' >&2; exit 3"), step("destroy", &format!("touch {}", marker.display()))], false).await;
    let last = u.last().unwrap();
    assert_eq!(last.status, TaskStatus::Failed);
    assert!(last.message.contains("step 2/3 (break) failed with exit code 3") && last.message.contains("no such database") && last.message.contains("not run"), "{}", last.message);
    assert!(!marker.exists(), "the step after the failed one never ran");
}

#[tokio::test]
async fn a_dry_run_executes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("touched");
    let (u, _d) = run(vec![step("touch", &format!("touch {}", marker.display()))], true).await;
    assert_eq!(u.last().unwrap().status, TaskStatus::Succeeded);
    assert!(!marker.exists());
}

#[test]
fn the_steps_are_checked_before_anything_runs() {
    assert!(check_shell_steps(&[step("a", "true")]).is_ok());
    assert!(check_shell_steps(&[]).is_err());
    assert!(check_shell_steps(&vec![step("a", "true"); 21]).is_err(), "at most 20 steps");
    assert!(check_shell_steps(&[step("", "true")]).is_err());
    assert!(check_shell_steps(&[step("a", "   ")]).is_err());
    assert!(check_shell_steps(&[step("a", &"x".repeat(8001))]).is_err());
    assert!(check_shell_steps(&[step("a", "true\0")]).is_err());
    assert!(check_shell_steps(&[step("line\nbreak", "true")]).is_err());
}

#[test]
fn a_long_output_keeps_its_head_and_its_tail() {
    use croustypatch_agent::docker_shell::clip;
    let all: String = (1..=300).map(|i| format!("line {i}\n")).collect();
    let c = clip(&all, 80);
    assert_eq!(c.len(), 81);
    assert_eq!((c[0].as_str(), c[20].as_str(), c[80].as_str()), ("line 1", "… 220 lines left out …", "line 300"));
    assert_eq!(clip("a\nb", 80), vec!["a", "b"]);
}

#[tokio::test]
async fn a_failure_after_the_first_change_rolls_back_by_itself() {
    let dir = tempfile::tempdir().unwrap();
    let (changed, undone, never) = (dir.path().join("changed"), dir.path().join("undone"), dir.path().join("never"));
    let steps = vec![step("backup", "true"), step("change", &format!("touch {}", changed.display())), step("start", "echo 'container is restarting' >&2; exit 1"), step("restore", &format!("touch {}", never.display()))];
    let rollback = vec![step("put back", &format!("rm {} && touch {}", changed.display(), undone.display()))];
    let (u, _d) = run_rb(steps, rollback, 1, false).await;
    let last = u.last().unwrap();
    assert_eq!(last.status, TaskStatus::Failed);
    assert!(last.message.contains("step 3/4 (start) failed") && last.message.contains("rolled back automatically"), "{}", last.message);
    assert!(undone.exists() && !changed.exists(), "the rollback ran");
    assert!(!never.exists(), "the steps after the failed one did not");
    assert!(last.log.join("\n").contains("rollback 1/1: put back"));
}

#[tokio::test]
async fn a_failure_before_any_change_rolls_nothing_back() {
    let dir = tempfile::tempdir().unwrap();
    let undone = dir.path().join("undone");
    let (u, _d) = run_rb(vec![step("backup", "exit 2"), step("stop", "true")], vec![step("put back", &format!("touch {}", undone.display()))], 1, false).await;
    let last = u.last().unwrap();
    assert_eq!(last.status, TaskStatus::Failed);
    assert!(last.message.contains("nothing had been changed yet"), "{}", last.message);
    assert!(!undone.exists(), "a container that was never stopped is not touched");
}

#[tokio::test]
async fn a_rollback_that_fails_says_so() {
    let (u, _d) = run_rb(vec![step("change", "true"), step("start", "exit 1")], vec![step("put back", "exit 5")], 0, false).await;
    let last = u.last().unwrap();
    assert_eq!(last.status, TaskStatus::Failed);
    assert!(last.message.contains("did not finish") && last.message.contains("by hand"), "{}", last.message);
}
