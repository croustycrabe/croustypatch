//! Arch Linux. Arch does not support partial upgrades, so patching is always a full `-Syu`.
use super::{parse_arrow_updates, Pin, RestorePoint};
use crate::exec::{self, Cmd, Runner};
use crate::runner::TaskLog;
use anyhow::{bail, Context, Result};
use chrono::Utc;
use croustypatch_common::protocol::PackageEntry;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};
use tokio::sync::Mutex;
use uuid::Uuid;

/// The agent's own copy of the repository databases. Arch has nothing like Debian's apt timers, so the system's copy
/// is only as new as the last `pacman -Sy` somebody typed; and refreshing that one without upgrading would leave the
/// machine open to a partial upgrade. Outside the 0700 state directory: pacman downloads as the `alpm` user.
const CHECK_DB: &str = "/var/cache/croustypatch/pacman-sync";
const LOCAL_DB: &str = "/var/lib/pacman/local";
/// Held while any pacman changes the system.
pub const LOCK: &str = "/var/lib/pacman/db.lck";
/// A little under the hourly inventory, so each of those syncs; extra inventories in between reuse the result.
const MAX_AGE: Duration = Duration::from_secs(55 * 60);
/// After a failed sync (it can take the full five minutes on a black-holed network), do not try again at once: the
/// inventories queued behind it would each wait as long.
const RETRY_AFTER: Duration = Duration::from_secs(10 * 60);
/// One sync or query at a time: they share the database and its lock file.
static CHECK_LOCK: Mutex<()> = Mutex::const_new(());

pub fn parse_installed(text: &str) -> Vec<(String, String)> {
    text.lines().filter_map(|l| l.split_once(' ').map(|(n, v)| (n.to_string(), v.trim().to_string()))).collect()
}

/// `arch-audit` lines: `Package openssl is affected by CVE-2022-4450, CVE-2022-4304. High risk! Update to 3.0.8-1!`
/// Returns name -> (CVEs, fix available).
pub fn parse_arch_audit(text: &str) -> HashMap<String, (Vec<String>, bool)> {
    static LINE: OnceLock<Regex> = OnceLock::new();
    static CVE: OnceLock<Regex> = OnceLock::new();
    let line = LINE.get_or_init(|| Regex::new(r"^Package (\S+) is affected by (.*)$").unwrap());
    let cve = CVE.get_or_init(|| Regex::new(r"CVE-\d{4}-\d{4,}").unwrap());
    let mut out: HashMap<String, (Vec<String>, bool)> = HashMap::new();
    for l in text.lines() {
        let Some(c) = line.captures(l.trim()) else { continue };
        let e = out.entry(c[1].to_string()).or_default();
        e.0.extend(cve.find_iter(&c[2]).map(|m| m.as_str().to_string()));
        e.1 |= c[2].contains("Update to");
    }
    out
}

fn age(path: &Path) -> Option<Duration> {
    SystemTime::now().duration_since(std::fs::symlink_metadata(path).ok()?.modified().ok()?).ok()
}

/// A database directory of our own whose list of installed packages is the system's (a link, never a copy).
/// Nothing here is ever deleted recursively: that link points at the real package database.
fn prepare(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    for d in dir.parent().into_iter().chain([dir]) {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755))?;
    }
    let local = dir.join("local");
    if std::fs::symlink_metadata(&local).is_err() {
        symlink(LOCAL_DB, &local)?;
    }
    // Left behind by a sync that was killed; a running one is never this old (it is stopped after five minutes).
    let lock = dir.join("db.lck");
    if age(&lock).is_some_and(|a| a > Duration::from_secs(600)) {
        std::fs::remove_file(&lock)?;
    }
    Ok(())
}

/// Download the current repository databases into our own directory. The caller holds `CHECK_LOCK`.
async fn sync(r: &Runner, dir: &Path) -> Result<()> {
    prepare(dir)?;
    std::fs::write(dir.join("last-attempt"), b"")?;
    let cmd = Cmd::new("pacman", &["-Sy", "--logfile", "/dev/null", "--dbpath"]).args([dir.to_string_lossy().into_owned()]).timeout(300);
    let out = r.read(cmd).await?;
    if !out.ok() {
        bail!("pacman -Sy (private database) failed: {}", out.stderr.trim());
    }
    std::fs::write(dir.join("last-sync"), b"")?;
    Ok(())
}

/// The hourly sync: only when the last good one is old, and not right after a failed one.
fn due(dir: &Path) -> bool {
    age(&dir.join("last-sync")).is_none_or(|a| a > MAX_AGE) && age(&dir.join("last-attempt")).is_none_or(|a| a > RETRY_AFTER)
}

/// "Check for updates": sync now, whatever the age of the last one.
pub async fn refresh(r: &Runner, log: &TaskLog) -> Result<()> {
    let _guard = CHECK_LOCK.lock().await;
    log.line(format!("checking the repositories (private database in {CHECK_DB}; the system one is not touched)"));
    sync(r, Path::new(CHECK_DB)).await
}

/// Pending updates as `name old -> new` lines.
async fn pending(r: &Runner) -> Result<String> {
    let _guard = CHECK_LOCK.lock().await;
    let dir = Path::new(CHECK_DB);
    if due(dir) {
        if let Err(e) = sync(r, dir).await {
            tracing::warn!("cannot check the repositories, the list of updates may be out of date: {e:#}");
        }
    }
    // Never synced (offline since installation, or not root): the system's database is all there is.
    let ours = std::fs::read_dir(dir.join("sync")).is_ok_and(|d| d.flatten().any(|f| f.path().extension().is_some_and(|x| x == "db")));
    let mut cmd = Cmd::new("pacman", &["-Qu"]);
    if ours {
        cmd = cmd.args(["--dbpath".to_string(), CHECK_DB.to_string()]);
    }
    let out = r.read(cmd).await?;
    // Exit code 1 with nothing to say means "no updates"; with an error it must not read as that.
    if !out.ok() && out.stderr.contains("error:") {
        bail!("pacman -Qu failed: {}", out.stderr.trim());
    }
    Ok(out.stdout)
}

pub async fn inventory(r: &Runner) -> Result<Vec<PackageEntry>> {
    let q = r.read(Cmd::new("pacman", &["-Q"])).await?;
    if !q.ok() {
        bail!("pacman -Q failed: {}", q.stderr.trim());
    }
    let updates: HashMap<String, String> = parse_arrow_updates(&pending(r).await?).into_iter().map(|(n, _, new)| (n, new)).collect();
    let audit = if exec::has_program("arch-audit") { r.read(Cmd::new("arch-audit", &[]).timeout(120)).await.ok().map(|o| parse_arch_audit(&o.stdout)).unwrap_or_default() } else { HashMap::new() };
    Ok(parse_installed(&q.stdout)
        .into_iter()
        .map(|(name, version)| {
            let candidate = updates.get(&name).cloned();
            let (cves, fixed) = audit.get(&name).cloned().unwrap_or_default();
            PackageEntry { is_security: candidate.is_some() && fixed, cves, candidate, source: "system".into(), meta: Default::default(), name, version }
        })
        .collect())
}

pub fn cache_file(dir: &Path, name: &str, version: &str) -> Option<String> {
    let prefix = format!("{name}-{version}-");
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let f = e.file_name().to_string_lossy().into_owned();
        // "<name>-<version>-<arch>.pkg.tar.<ext>": the remainder must be exactly an arch + extension
        if let Some(rest) = f.strip_prefix(&prefix) {
            if !rest.contains('-') && rest.contains(".pkg.tar") && !rest.ends_with(".sig") {
                return Some(e.path().to_string_lossy().into_owned());
            }
        }
    }
    None
}

pub fn snapshot(task: Uuid, names: &[String], installed: &HashMap<String, String>, log: &TaskLog) -> Result<RestorePoint> {
    // A full upgrade touches everything with a candidate; the pending list is `names`.
    let dir = Path::new("/var/cache/pacman/pkg");
    let (mut pins, mut files, mut missing) = (vec![], vec![], vec![]);
    let wanted: HashSet<&String> = names.iter().collect();
    for (n, v) in installed.iter().filter(|(n, _)| wanted.contains(n)) {
        pins.push(Pin { name: n.clone(), version: v.clone() });
        match cache_file(dir, n, v) {
            Some(f) => files.push(f),
            None => missing.push(format!("{n}={v}")),
        }
    }
    log.line(format!("restore point: {} packages pinned, {} found in the pacman cache, {} missing", pins.len(), files.len(), missing.len()));
    Ok(RestorePoint { task_id: task, created_at: Utc::now(), pins, extra: serde_json::json!({ "files": files }), unrestorable: missing })
}

pub async fn apply(r: &Runner, log: &TaskLog) -> Result<()> {
    let out = r.mutate(Cmd::new("pacman", &["-Syu", "--noconfirm"]).timeout(3600), log).await?;
    if !out.ok() {
        bail!("pacman -Syu exited with {}: {}", out.code, out.stderr.trim().lines().last().unwrap_or(""));
    }
    Ok(())
}

pub async fn restore(r: &Runner, rp: &RestorePoint, log: &TaskLog) -> Result<()> {
    let files: Vec<String> = rp.extra.get("files").and_then(|f| f.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect()).unwrap_or_default();
    if files.is_empty() {
        bail!("no cached package files to restore from");
    }
    let out = r.mutate(Cmd::new("pacman", &["-U", "--noconfirm"]).args(files).timeout(3600), log).await?;
    if !out.ok() {
        bail!("pacman -U exited with {}: {}", out.code, out.stderr.trim().lines().last().unwrap_or(""));
    }
    Ok(())
}

/// The running kernel's modules disappear when the kernel package is upgraded.
pub async fn reboot_required(r: &Runner) -> bool {
    let Ok(out) = r.read(Cmd::new("uname", &["-r"])).await else { return false };
    let running = out.stdout.trim();
    !running.is_empty() && !Path::new("/usr/lib/modules").join(running).exists()
}
