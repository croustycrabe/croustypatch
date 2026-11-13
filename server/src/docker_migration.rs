//! Docker migration console: prebuilt command lines for moving a container to another image when a new tag is not
//! enough (a database's major version: the new image cannot open the old data directory). They are drafts for a
//! person to read and edit, then run from the Docker page (`POST /api/v1/docker/shell`); nothing here runs by itself.
//!
//! Every template starts with a backup, never deletes anything (the old data directory and the compose file are
//! renamed with a `.pre-upgrade` suffix) and comes with the steps that put them back. Names that end up in a command
//! are checked first: a container, image or tag with a character a shell could read is refused.
use croustypatch_common::protocol::ShellStep;
use serde::Serialize;

pub const BACKUP_DIR: &str = "/var/backups/croustypatch";

/// What a template is built from: one container and the image it moves to.
#[derive(Debug, Clone)]
pub struct Ctx {
    /// Container name, without the `docker:` prefix.
    pub container: String,
    /// The image the container runs (`postgres:17-alpine`).
    pub image: String,
    /// The tag it moves to (`18-alpine`).
    pub to_tag: String,
    pub project: Option<String>,
    pub service: Option<String>,
    pub compose_dir: Option<String>,
    pub compose_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Template {
    pub id: String,
    pub title: String,
    pub description: String,
    pub steps: Vec<ShellStep>,
    /// What puts things back when the migration went wrong (also editable, run the same way). Agents that can run it
    /// by themselves do so when a step fails at or after `rollback_from`.
    pub rollback: Vec<ShellStep>,
    /// Index of the first step that changes anything: a failure before it needs no rollback.
    pub rollback_from: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Postgres,
    Mysql,
    Mongo,
    Redis,
    Other,
}

/// The kind of software an image is, from the words of its repository name.
pub fn family(image: &str) -> Family {
    let repo = image.split('@').next().unwrap_or(image);
    let repo = match repo.rfind(':') {
        Some(i) if repo.rfind('/').is_none_or(|s| i > s) => &repo[..i],
        _ => repo,
    };
    let repo = repo.to_ascii_lowercase();
    let words: Vec<&str> = repo.split(|c: char| !c.is_ascii_alphanumeric()).collect();
    let has = |names: &[&str]| words.iter().any(|w| names.contains(w));
    if has(&["postgres", "postgresql", "postgis", "pgvector", "pgvecto", "vectorchord", "timescale", "timescaledb"]) {
        Family::Postgres
    } else if has(&["mysql", "mariadb", "percona"]) {
        Family::Mysql
    } else if has(&["mongo", "mongodb"]) {
        Family::Mongo
    } else if has(&["redis", "valkey", "keydb", "dragonfly"]) {
        Family::Redis
    } else {
        Family::Other
    }
}

/// Container names as Docker allows them.
pub fn valid_container(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()) && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// An image reference without anything a shell or sed would read.
pub fn valid_image(s: &str) -> bool {
    !s.is_empty() && s.len() <= 300 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '@' | '+' | '-'))
}

pub fn valid_tag(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// `postgres:17-alpine` and `18-alpine` give `postgres:18-alpine`; a registry port is not a tag.
pub fn with_tag(image: &str, tag: &str) -> String {
    let base = image.split('@').next().unwrap_or(image);
    match base.rfind(':') {
        Some(i) if base.rfind('/').is_none_or(|s| i > s) => format!("{}:{tag}", &base[..i]),
        _ => format!("{base}:{tag}"),
    }
}

/// The tag of an image reference (`postgres:17-alpine` gives `17-alpine`); a registry port is not a tag.
pub fn tag_of(image: &str) -> Option<&str> {
    let base = image.split('@').next().unwrap_or(image);
    match base.rfind(':') {
        Some(i) if base.rfind('/').is_none_or(|s| i > s) => Some(&base[i + 1..]),
        _ => None,
    }
}

/// The PostgreSQL major version a tag stands for: `pg16` anywhere in it (TimescaleDB's `2.17.0-pg16`), else the number
/// it starts with (`17-alpine`, `17.6.1.136`, `16-vectorchord1.1.1`). None: `latest` and the like.
pub fn pg_major(tag: &str) -> Option<u32> {
    let t = tag.to_ascii_lowercase();
    if let Some(i) = t.find("pg") {
        let d: String = t[i + 2..].chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(n) = d.parse() {
            return Some(n);
        }
    }
    let d: String = t.trim_start_matches('v').chars().take_while(|c| c.is_ascii_digit()).collect();
    d.parse().ok().filter(|n: &u32| *n < 100)
}

/// Supabase's database image: its own roles, extensions and init scripts, so a dump restored into a fresh cluster is
/// not an upgrade path it supports.
pub fn is_supabase(image: &str) -> bool {
    image.to_ascii_lowercase().split(':').next().unwrap_or("").rsplit('/').collect::<Vec<_>>().windows(2).any(|w| w[0] == "postgres" && w[1] == "supabase")
}

/// How a PostgreSQL move relates to the data directory: the same major keeps it as it is; 18 and later images keep
/// their data in `/var/lib/postgresql/<major>/…`, so the mount moves up one level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgMove {
    /// Same major version: only the image changes.
    SameMajor,
    /// Another major (or unknown): dump, new data directory, restore.
    Migrate { relocate: bool },
}

pub fn pg_move(ctx: &Ctx) -> PgMove {
    let from = tag_of(&ctx.image).and_then(pg_major);
    let to = pg_major(&ctx.to_tag);
    match (from, to) {
        (Some(a), Some(b)) if a == b => PgMove::SameMajor,
        (a, Some(b)) => PgMove::Migrate { relocate: b >= 18 && a.is_none_or(|a| a < 18) },
        (_, None) => PgMove::Migrate { relocate: false },
    }
}

/// What a person should know before using the templates of this container.
pub fn advice(ctx: &Ctx) -> Vec<String> {
    let mut out = vec![];
    if family(&ctx.image) != Family::Postgres {
        return out;
    }
    match pg_move(ctx) {
        PgMove::SameMajor => out.push(format!("Same PostgreSQL major version ({}): the data directory stays as it is, only the image changes, after a backup.", tag_of(&ctx.image).and_then(pg_major).unwrap_or_default())),
        PgMove::Migrate { relocate } => {
            if is_supabase(&ctx.image) {
                out.push("Supabase's database image ships its own roles, extensions and init scripts: a dump restored into a new cluster is not a supported upgrade. Follow Supabase's upgrade guide (pg_upgrade); only a read-only look is offered here.".into());
            } else if relocate {
                out.push("PostgreSQL 18 and later images keep their data in /var/lib/postgresql/<major>/…: the data mount is changed from /var/lib/postgresql/data to /var/lib/postgresql in the compose file. If the compose file is not one this agent can read, change the mount by hand before part 2.".into());
            }
        }
    }
    out
}

/// Inside single quotes for a shell.
fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn sed_pattern(s: &str) -> String {
    s.chars().flat_map(|c| if matches!(c, '\\' | '/' | '.' | '*' | '[' | ']' | '^' | '$') { vec!['\\', c] } else { vec![c] }).collect()
}

fn sed_replacement(s: &str) -> String {
    s.chars().flat_map(|c| if matches!(c, '\\' | '&' | '/') { vec!['\\', c] } else { vec![c] }).collect()
}

fn step(title: &str, command: impl Into<String>) -> ShellStep {
    ShellStep { title: title.into(), command: command.into() }
}

fn compose_cmd(ctx: &Ctx, tail: &str) -> Option<String> {
    if ctx.compose_files.is_empty() {
        return None;
    }
    let mut s = String::from("docker compose");
    if let Some(d) = &ctx.compose_dir {
        s += &format!(" --project-directory {}", sq(d));
    }
    for f in &ctx.compose_files {
        s += &format!(" -f {}", sq(f));
    }
    if let Some(p) = &ctx.project {
        s += &format!(" -p {}", sq(p));
    }
    Some(format!("{s} {tail}"))
}

/// Waits until `probe` succeeds, and gives up early with the container's logs when it keeps restarting or has exited
/// (a new image that cannot open its data directory), instead of waiting two minutes for nothing.
fn wait_ready(c: &str, probe: &str) -> String {
    format!(
        "R=0; for i in $(seq 1 60); do S=$(docker inspect -f '{{{{.State.Status}}}}' {c} 2>/dev/null); case \"$S\" in restarting) R=$((R+1));; exited|dead) R=99;; *) R=0;; esac; if [ \"$R\" -ge 4 ]; then echo \"{c} is $S, not starting: its last logs:\"; docker logs --tail 30 {c} 2>&1; exit 1; fi; {probe} >/dev/null 2>&1 && {{ echo \"{c} answers\"; exit 0; }}; sleep 2; done; echo \"{c} did not answer in two minutes\"; docker logs --tail 30 {c} 2>&1; exit 1"
    )
}

/// What differs between the families of databases.
struct Spec {
    name: &'static str,
    /// Writes the backup to the file given as `$DUMP` and checks it is not empty.
    dump: String,
    extension: &'static str,
    /// Container paths of the data directory (the first mount that matches is moved aside); empty: data stays.
    data: &'static [&'static str],
    ready: String,
    /// Feeds `$DUMP` back (None: the data stays in place and nothing is restored).
    restore: Option<String>,
    check: String,
}

fn spec(ctx: &Ctx, family: Family) -> Option<Spec> {
    let c = &ctx.container;
    Some(match family {
        Family::Postgres => Spec {
            name: "PostgreSQL",
            dump: format!("docker exec {c} sh -c 'pg_dumpall -U \"${{POSTGRES_USER:-postgres}}\"' > \"$DUMP\" && test -s \"$DUMP\" && ls -lh \"$DUMP\""),
            extension: "sql",
            data: &["/var/lib/postgresql/data", "/var/lib/postgresql"],
            ready: wait_ready(c, &format!("docker exec {c} pg_isready -q")),
            restore: Some(format!("docker exec -i {c} sh -c 'psql -U \"${{POSTGRES_USER:-postgres}}\" -d postgres -q' < \"$DUMP\"")),
            check: format!("docker exec {c} sh -c 'psql -U \"${{POSTGRES_USER:-postgres}}\" -d postgres -c \"\\l\"'"),
        },
        Family::Mysql => {
            let pw = "-uroot -p\"${MYSQL_ROOT_PASSWORD:-$MARIADB_ROOT_PASSWORD}\"";
            Spec {
                name: "MySQL / MariaDB",
                dump: format!("docker exec {c} sh -c 'D=$(command -v mariadb-dump || command -v mysqldump); \"$D\" --all-databases --single-transaction --routines --events {pw}' > \"$DUMP\" && test -s \"$DUMP\" && ls -lh \"$DUMP\""),
                extension: "sql",
                data: &["/var/lib/mysql"],
                ready: wait_ready(c, &format!("docker exec {c} sh -c 'M=$(command -v mariadb-admin || command -v mysqladmin); \"$M\" ping {pw} --silent'")),
                restore: Some(format!("docker exec -i {c} sh -c 'M=$(command -v mariadb || command -v mysql); \"$M\" {pw}' < \"$DUMP\"")),
                check: format!("docker exec {c} sh -c 'M=$(command -v mariadb || command -v mysql); \"$M\" {pw} -e \"SHOW DATABASES\"'"),
            }
        }
        Family::Mongo => {
            let auth = "${MONGO_INITDB_ROOT_USERNAME:+-u \"$MONGO_INITDB_ROOT_USERNAME\" -p \"$MONGO_INITDB_ROOT_PASSWORD\" --authenticationDatabase admin}";
            Spec {
                name: "MongoDB",
                dump: format!("docker exec {c} sh -c 'mongodump --archive --gzip {auth}' > \"$DUMP\" && test -s \"$DUMP\" && ls -lh \"$DUMP\""),
                extension: "archive.gz",
                data: &["/data/db"],
                ready: wait_ready(c, &format!("docker exec {c} mongosh --quiet --eval 'db.runCommand({{ping:1}}).ok' | grep -q 1")),
                restore: Some(format!("docker exec -i {c} sh -c 'mongorestore --archive --gzip {auth}' < \"$DUMP\"")),
                check: format!("docker exec {c} mongosh --quiet --eval 'db.adminCommand({{listDatabases:1}}).databases.map(d => d.name)'"),
            }
        }
        Family::Redis => Spec {
            name: "Redis / Valkey",
            dump: format!("docker exec {c} sh -c 'c=$(command -v valkey-cli || command -v redis-cli); \"$c\" SAVE' && docker cp {c}:/data/dump.rdb \"$DUMP\" && ls -lh \"$DUMP\""),
            extension: "rdb",
            data: &[],
            ready: wait_ready(c, &format!("docker exec {c} sh -c 'c=$(command -v valkey-cli || command -v redis-cli); \"$c\" PING' | grep -q PONG")),
            restore: None,
            check: format!("docker exec {c} sh -c 'c=$(command -v valkey-cli || command -v redis-cli); \"$c\" DBSIZE'"),
        },
        Family::Other => return None,
    })
}

fn dump_path(ctx: &Ctx, ext: &str) -> String {
    format!("{BACKUP_DIR}/{}-pre-upgrade.{ext}", ctx.container)
}

/// Finds the host path of the container's data mount (the first destination that matches) in `$SRC`.
fn find_src(ctx: &Ctx, dests: &[&str]) -> String {
    let cond = dests.iter().map(|d| format!("(eq .Destination \"{d}\")")).collect::<Vec<_>>().join(" ");
    let cond = if dests.len() > 1 { format!("or {cond}") } else { cond };
    format!(
        "SRC=$(docker inspect -f '{{{{range .Mounts}}}}{{{{if {cond}}}}}{{{{.Source}}}}{{{{end}}}}{{{{end}}}}' {c}); [ -n \"$SRC\" ] || {{ echo \"no data mount ({list}) found on {c}: do this step by hand\"; exit 1; }}",
        c = ctx.container,
        list = dests.join(" or ")
    )
}

/// The compose file gets the new image. With `relocate` (PostgreSQL 18 and later) the data mount also moves from
/// `/var/lib/postgresql/data` to `/var/lib/postgresql`, in both the short (`src:dest`) and long (`target:`) syntax,
/// and the step fails when the file had no such mount to move: the new image would refuse to start on it.
fn retag_step(ctx: &Ctx, new_image: &str, relocate: bool) -> Option<ShellStep> {
    if ctx.compose_files.is_empty() {
        return None;
    }
    let files = ctx.compose_files.iter().map(|f| sq(f)).collect::<Vec<_>>().join(" ");
    let (title, mount) = if relocate {
        (
            "Change the image and the data mount in the compose file (a copy is kept next to it)",
            " && N=$(grep -cE ':/var/lib/postgresql/data([\"[:space:]]|$)|target: *[\"]?/var/lib/postgresql/data' \"$F\"); [ \"$N\" = 1 ] || { echo \"$F: expected exactly one data mount on /var/lib/postgresql/data, found $N: restoring the file, change it by hand\"; cp -p \"$F.pre-upgrade\" \"$F\"; exit 1; } && sed -i -E 's#:/var/lib/postgresql/data([\"[:space:]]|$)#:/var/lib/postgresql\\1#; s#(target: *[\"]?)/var/lib/postgresql/data#\\1/var/lib/postgresql#' \"$F\" && echo \"$F: data mount is now /var/lib/postgresql (PostgreSQL 18+ keeps its data in a subdirectory of it)\"",
        )
    } else {
        ("Change the image in the compose file (a copy is kept next to it)", "")
    };
    Some(step(
        title,
        format!(
            "DONE=0; for F in {files}; do if grep -qF {old} \"$F\"; then cp -p \"$F\" \"$F.pre-upgrade\" && sed -i 's|{pat}|{rep}|' \"$F\" && echo \"$F: {old_plain} -> {new}\"{mount} && DONE=1; fi; done; [ \"$DONE\" = 1 ] || {{ echo \"{old_plain} is not written in the compose file(s) (a variable?): change the image by hand, then run the next steps\"; exit 1; }}",
            old = sq(&ctx.image),
            old_plain = ctx.image,
            pat = sed_pattern(&ctx.image),
            rep = sed_replacement(new_image),
            new = new_image,
        ),
    ))
}

/// Backup, move the old data aside, new image, restore: the steps for a database whose new major cannot read the old
/// data. Without a compose file this agent can read, the change of image and the start are left to the person, and the
/// template comes in two parts around them.
fn database(ctx: &Ctx, family: Family) -> Vec<Template> {
    let Some(sp) = spec(ctx, family) else { return vec![] };
    // PostgreSQL: the same major keeps its data directory, 18 and later moves the mount; Supabase's image has no dump path
    let pg = if family == Family::Postgres { Some(pg_move(ctx)) } else { None };
    if family == Family::Postgres && is_supabase(&ctx.image) && pg != Some(PgMove::SameMajor) {
        return vec![];
    }
    let same_major = pg == Some(PgMove::SameMajor);
    let relocate = matches!(pg, Some(PgMove::Migrate { relocate: true }));
    let new_image = with_tag(&ctx.image, &ctx.to_tag);
    let c = &ctx.container;
    let dump = dump_path(ctx, sp.extension);
    let env = format!("DUMP={}; ", sq(&dump));
    let mut before = vec![
        step("Check the container and the free space", format!("docker inspect -f '{{{{.Name}}}} {{{{.State.Status}}}} {{{{.Config.Image}}}}' {c}; mkdir -p {BACKUP_DIR}; df -h {BACKUP_DIR}")),
        step(&format!("Back up the data ({}) to a file", sp.name), format!("mkdir -p {BACKUP_DIR} && {env}{}", sp.dump)),
    ];
    let moves = !sp.data.is_empty() && !same_major;
    // the first step that changes something: a failure before it leaves everything as it was
    let mut rollback_from = before.len();
    if moves {
        before.push(step("Stop the container", format!("docker stop {c}")));
        before.push(step(
            "Move the old data directory aside (kept, not deleted)",
            format!("{}; test ! -e \"$SRC.pre-upgrade\" || {{ echo \"$SRC.pre-upgrade already exists: rename or remove it first\"; exit 1; }}; mv \"$SRC\" \"$SRC.pre-upgrade\" && mkdir -p \"$SRC\" && echo \"old data kept in $SRC.pre-upgrade\"", find_src(ctx, sp.data)),
        ));
    }
    let mut change = vec![];
    if let Some(r) = retag_step(ctx, &new_image, relocate) {
        change.push(r);
    }
    if let Some(up) = compose_cmd(ctx, &format!("up -d --no-deps {}", ctx.service.as_deref().map(sq).unwrap_or_else(|| sq(c)))) {
        change.push(step(&format!("Start it on {new_image}"), up));
    }
    let mut after = vec![step("Wait until it answers (gives up early if it keeps restarting)", sp.ready.clone())];
    if let (Some(restore), false) = (&sp.restore, same_major) {
        after.push(step("Restore the backup", format!("{env}{restore}")));
    }
    after.push(step("Check the result", sp.check.clone()));

    // puts things back: the failed data directory is kept aside, the old one and the old compose file return
    let mut rollback = vec![step("Stop the container", format!("docker stop {c} 2>/dev/null; true"))];
    if moves {
        rollback.push(step(
            "Put the old data directory back",
            format!("{}; test -e \"$SRC.pre-upgrade\" || {{ echo \"$SRC.pre-upgrade not found: nothing to put back\"; exit 1; }}; mv \"$SRC\" \"$SRC.failed-upgrade\" && mv \"$SRC.pre-upgrade\" \"$SRC\" && echo \"the failed data is in $SRC.failed-upgrade\"", find_src(ctx, sp.data)),
        ));
    }
    if !ctx.compose_files.is_empty() {
        let files = ctx.compose_files.iter().map(|f| sq(f)).collect::<Vec<_>>().join(" ");
        rollback.push(step("Put the old image back in the compose file", format!("for F in {files}; do [ -f \"$F.pre-upgrade\" ] && cp -p \"$F.pre-upgrade\" \"$F\" && echo \"$F restored\"; done; true")));
        if let Some(up) = compose_cmd(ctx, &format!("up -d --no-deps {}", ctx.service.as_deref().map(sq).unwrap_or_else(|| sq(c)))) {
            rollback.push(step("Start it on the old image", up));
        }
    } else {
        rollback.push(step("Start it on the old image", format!("echo 'Put {} back in the tool that manages this stack and start it from there'", ctx.image)));
    }

    let what = if same_major {
        format!("{} {} → {}: same major version, so the data directory is kept. A backup is taken first, then only the image changes.", sp.name, ctx.image, new_image)
    } else {
        let w = format!("{} {} → {}: the new image cannot open the old data directory, so the data is dumped, the old directory is moved aside and the dump is restored into a new one.", sp.name, ctx.image, new_image);
        if family == Family::Postgres { format!("{w} Restoring prints \"role postgres already exists\" for the account the new cluster already has: that is normal.") } else { w }
    };
    if same_major {
        rollback_from = before.len();
    }
    if change.is_empty() {
        // no compose file to drive: the person changes the image and starts the container between the two parts
        vec![
            Template { id: "db-migrate-1".into(), title: "Part 1: back up and move the old data aside".into(), description: format!("{what} This stack has no compose file the agent can read: after part 1, change the image to {new_image} in the tool that manages it and start it, then run part 2."), steps: before, rollback: rollback.clone(), rollback_from },
            Template { id: "db-migrate-2".into(), title: "Part 2: restore and check (after the new image is running)".into(), description: "Run once the container is running on the new image.".into(), steps: after, rollback, rollback_from: usize::MAX },
        ]
    } else {
        let steps: Vec<ShellStep> = before.into_iter().chain(change).chain(after).collect();
        let (id, title) = if same_major { ("db-update", format!("Update {} to {} (same major version)", sp.name, ctx.to_tag)) } else { ("db-migrate", format!("Migrate {} to {}", sp.name, ctx.to_tag)) };
        vec![Template { id: id.into(), title, description: what, steps, rollback, rollback_from }]
    }
}

/// A new tag for anything else: back up the data directories, change the image, start it, show the logs.
fn plain(ctx: &Ctx) -> Template {
    let new_image = with_tag(&ctx.image, &ctx.to_tag);
    let c = &ctx.container;
    let mut steps = vec![step(
        "Back up the data directories (can be large)",
        format!(
            "mkdir -p {BACKUP_DIR} && docker inspect -f '{{{{range .Mounts}}}}{{{{.Source}}}}{{{{\"\\n\"}}}}{{{{end}}}}' {c} | sort -u | while read -r S; do [ -n \"$S\" ] && [ -e \"$S\" ] && tar -czf \"{BACKUP_DIR}/{c}-$(basename \"$S\").tgz\" -C \"$(dirname \"$S\")\" \"$(basename \"$S\")\" && echo \"saved $S\"; done; ls -lh {BACKUP_DIR} | tail -5"
        ),
    )];
    if let Some(r) = retag_step(ctx, &new_image, false) {
        steps.push(r);
    }
    if let Some(up) = compose_cmd(ctx, &format!("up -d --no-deps {}", ctx.service.as_deref().map(sq).unwrap_or_else(|| sq(c)))) {
        steps.push(step(&format!("Start it on {new_image}"), up));
    } else {
        steps.push(step("Change the image and start it", format!("echo 'Change the image to {new_image} in the tool that manages this stack, then start it from there'")));
    }
    steps.push(step("Show its state and last logs", format!("sleep 5; docker inspect -f '{{{{.State.Status}}}} {{{{if .State.Health}}}}{{{{.State.Health.Status}}}}{{{{end}}}}' {c}; docker logs --tail 30 {c} 2>&1")));
    let mut rollback = vec![];
    if !ctx.compose_files.is_empty() {
        let files = ctx.compose_files.iter().map(|f| sq(f)).collect::<Vec<_>>().join(" ");
        rollback.push(step("Put the old image back in the compose file", format!("for F in {files}; do [ -f \"$F.pre-upgrade\" ] && cp -p \"$F.pre-upgrade\" \"$F\" && echo \"$F restored\"; done; true")));
        if let Some(up) = compose_cmd(ctx, &format!("up -d --no-deps {}", ctx.service.as_deref().map(sq).unwrap_or_else(|| sq(c)))) {
            rollback.push(step("Start it on the old image", up));
        }
    }
    // the backup changes nothing: the compose file is the first change
    Template { id: "generic".into(), title: format!("Back up and move to {}", ctx.to_tag), description: format!("{} → {new_image}: a backup of its data directories, the new image, a look at the logs.", ctx.image), steps, rollback, rollback_from: 1 }
}

/// Read-only lines to look at the container before deciding anything.
fn inspect(ctx: &Ctx) -> Template {
    let c = &ctx.container;
    let mut steps = vec![
        step("State and image", format!("docker inspect -f 'name={{{{.Name}}}} image={{{{.Config.Image}}}} state={{{{.State.Status}}}} started={{{{.State.StartedAt}}}}' {c}")),
        step("Mounts (what holds its data)", format!("docker inspect -f '{{{{range .Mounts}}}}{{{{.Type}}}} {{{{.Source}}}} -> {{{{.Destination}}}}{{{{\"\\n\"}}}}{{{{end}}}}' {c}")),
        step("Last logs", format!("docker logs --tail 40 {c} 2>&1")),
        step("Free disk space", format!("df -h / {BACKUP_DIR} 2>/dev/null || df -h /")),
    ];
    if let Some(cfg) = compose_cmd(ctx, "config --quiet && echo 'compose file is valid'") {
        steps.push(step("The compose file is valid", cfg));
    }
    Template { id: "inspect".into(), title: "Look first (read-only)".into(), description: "Nothing is changed: state, mounts, logs and free space.".into(), steps, rollback: vec![], rollback_from: 0 }
}

/// The templates for one container, the most specific first.
pub fn templates(ctx: &Ctx) -> Vec<Template> {
    let fam = family(&ctx.image);
    // Supabase's database across majors has no supported path here, and neither does a plain tag change on its data
    if fam == Family::Postgres && is_supabase(&ctx.image) && pg_move(ctx) != PgMove::SameMajor {
        return vec![inspect(ctx)];
    }
    let mut out = database(ctx, fam);
    out.push(plain(ctx));
    out.push(inspect(ctx));
    out
}

// ------------------------------------------------------------------------------------------------ AI draft

/// What the model is told. The plan is a DRAFT: a person reads and edits every command before anything runs.
pub const AI_SYSTEM: &str = "You help a system administrator migrate ONE Docker container to another image version on a Linux host, where \
the new image cannot simply replace the old one (for instance a database major version). You receive the container, \
its image and the target tag, where its compose files are, and a baseline list of shell steps. Write the steps to \
run as root on the host, one after the other, adapted to this software and these versions (data directory, dump and \
restore tools, version-specific upgrade notes you are sure of). Rules: the first steps back up the data to /var/backups/croustypatch; \
never delete anything (rename with a .pre-upgrade suffix instead); stop at the first failure is automatic, so every \
step must exit non-zero when it did not work; use only docker, docker compose, sh and standard tools; use the \
container, service and file names you are given and no others; never write a password or secret in a command (read \
them from the container's own environment, as the baseline does); no downloads; at most 12 steps. Answer with ONE JSON \
object and nothing else: {\"summary\": one or two sentences, \"risks\": [up to 4 short sentences on what could go wrong, \
including anything you are not sure about], \"steps\": [{\"title\": short, \"command\": shell}]}.";

/// The message sent with [`AI_SYSTEM`]: names, tags and paths only; never environment values or file contents.
pub fn ai_prompt(ctx: &Ctx, baseline: &[ShellStep]) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "container": ctx.container, "image": ctx.image, "target_image": with_tag(&ctx.image, &ctx.to_tag), "kind": family(&ctx.image),
        "compose": { "project": ctx.project, "service": ctx.service, "directory": ctx.compose_dir, "files": ctx.compose_files },
        "baseline_steps": baseline,
    }))
    .unwrap_or_default()
}

#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    pub summary: String,
    pub risks: Vec<String>,
    pub steps: Vec<ShellStep>,
}

fn one_line(s: &str, max: usize) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ").chars().take(max).collect()
}

/// The plan in a model's answer (a JSON object, possibly inside a code fence or after a sentence), or why it is not usable.
pub fn parse_plan(text: &str) -> Result<Plan, String> {
    let (a, b) = (text.find('{').ok_or("no JSON object in the answer")?, text.rfind('}').ok_or("no JSON object in the answer")?);
    if b < a {
        return Err("no JSON object in the answer".into());
    }
    let v: serde_json::Value = serde_json::from_str(&text[a..=b]).map_err(|e| format!("the answer is not valid JSON ({e})"))?;
    let steps: Vec<ShellStep> = v
        .get("steps")
        .and_then(|s| s.as_array())
        .ok_or("the answer has no steps")?
        .iter()
        .filter_map(|s| Some(ShellStep { title: one_line(s.get("title")?.as_str()?, 120), command: s.get("command")?.as_str()?.trim().to_string() }))
        .collect();
    if steps.len() > 12 {
        return Err("the plan has more than 12 steps".into());
    }
    croustypatch_common::protocol::check_shell_steps(&steps)?;
    let risks = v.get("risks").and_then(|r| r.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).map(|x| one_line(x, 300)).filter(|x| !x.is_empty()).take(4).collect()).unwrap_or_default();
    Ok(Plan { summary: one_line(v.get("summary").and_then(|s| s.as_str()).unwrap_or(""), 400), risks, steps })
}

/// What in a command deserves a second look before it runs (shown next to the step; a person decides).
pub fn warnings(command: &str) -> Vec<&'static str> {
    let c = command.to_ascii_lowercase();
    let mut out = vec![];
    let mut add = |hit: bool, label: &'static str| {
        if hit && !out.contains(&label) {
            out.push(label);
        }
    };
    add(c.contains("rm -") || c.contains("rmdir") || c.contains("shred") || c.contains("unlink "), "deletes files");
    add(c.contains("docker volume rm") || c.contains("docker volume prune") || c.contains("docker system prune") || c.contains("docker image prune") || c.contains("compose down -v") || c.contains("down --volumes"), "deletes Docker data");
    add(c.contains("docker rm"), "removes a container");
    add(c.contains("drop database") || c.contains("drop table") || c.contains("drop schema") || c.contains("truncate "), "drops data in a database");
    add(c.contains("mkfs") || c.contains("dd if=") || c.contains("dd of=") || c.contains("/dev/sd") || c.contains("/dev/nvme") || c.contains("wipefs"), "writes to a disk");
    add(c.contains("curl ") || c.contains("wget ") || c.contains("| sh") || c.contains("| bash") || c.contains("|sh"), "downloads or runs something from the network");
    add(c.contains("shutdown") || c.contains("reboot") || c.contains("poweroff") || c.contains("systemctl stop") || c.contains("systemctl restart"), "restarts or stops the host or a service");
    add(c.contains("chmod -r") || c.contains("chown -r /") || c.contains("--force") || c.contains(" -f /"), "forces or changes permissions widely");
    add(c.contains("password=") || c.contains("passwd ") || c.contains("-p'") || (c.contains("-p") && c.contains("secret")), "may contain a password");
    out
}
