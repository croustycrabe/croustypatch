//! Group scope of a role: which machine groups (and so which hosts) a user may see and change.
//!
//! A role either sees every host (`all_groups`, the default and what the built-in roles have) or only the hosts that
//! are members of a group it holds a grant on (`role_group_access`: `read` or `write`, and `write` implies `read`).
//! The scope narrows permissions, it never widens them: the effective right is `permission AND group scope`.
//! A host that belongs to no group is visible only to all-groups roles. A host that is not visible does not exist for
//! the user: the API answers 404, not 403. A visible host the user may only read answers 403 to a change.
use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::schema::{host_group_members, role_group_access, tasks};
use diesel::prelude::*;
use serde_json::{json, Value};
use std::collections::HashSet;
use uuid::Uuid;

/// What a role may reach, as loaded with the user on every request.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    pub all: bool,
    /// Groups the role may read (includes the writable ones).
    pub read: Vec<Uuid>,
    /// Groups the role may change.
    pub write: Vec<Uuid>,
}

impl Scope {
    pub fn everything() -> Self {
        Scope { all: true, ..Default::default() }
    }

    /// The scope of a role: `all_groups`, or its grants.
    pub fn load(c: &mut PgConnection, role_id: Uuid, all_groups: bool) -> ApiResult<Scope> {
        if all_groups {
            return Ok(Scope::everything());
        }
        let grants: Vec<(Uuid, String)> = role_group_access::table.filter(role_group_access::role_id.eq(role_id)).select((role_group_access::group_id, role_group_access::access)).load(c)?;
        Ok(Scope {
            all: false,
            read: grants.iter().map(|(g, _)| *g).collect(),
            write: grants.iter().filter(|(_, a)| a == "write").map(|(g, _)| *g).collect(),
        })
    }
}

/// The grants of a role as the API shows them.
pub fn grants_json(c: &mut PgConnection, role_id: Uuid) -> ApiResult<Value> {
    let rows: Vec<(Uuid, String)> = role_group_access::table.filter(role_group_access::role_id.eq(role_id)).order(role_group_access::group_id.asc()).select((role_group_access::group_id, role_group_access::access)).load(c)?;
    Ok(json!(rows.into_iter().map(|(g, a)| json!({ "group_id": g, "access": a })).collect::<Vec<_>>()))
}

impl AuthUser {
    /// Does the role see every host and group?
    pub fn all_groups(&self) -> bool {
        self.scope.all
    }

    /// For global things that cannot be cut by group (server logs, notification history, the CVE feed, reports):
    /// a scoped role does not get them.
    pub fn require_all_groups(&self) -> ApiResult<()> {
        if self.scope.all {
            Ok(())
        } else {
            Err(ApiError::forbidden("this is not available to a role limited to some machine groups"))
        }
    }

    pub fn group_visible(&self, g: Uuid) -> bool {
        self.scope.all || self.scope.read.contains(&g)
    }

    pub fn group_writable(&self, g: Uuid) -> bool {
        self.scope.all || self.scope.write.contains(&g)
    }

    /// The groups to show: `None` = all of them.
    pub fn visible_groups(&self) -> Option<&[Uuid]> {
        (!self.scope.all).then_some(self.scope.read.as_slice())
    }

    fn groups_for(&self, write: bool) -> &[Uuid] {
        if write {
            &self.scope.write
        } else {
            &self.scope.read
        }
    }

    /// The hosts this user may see (`write` = may change). `None` means every host (no filtering needed).
    pub fn host_ids(&self, c: &mut PgConnection, write: bool) -> ApiResult<Option<Vec<Uuid>>> {
        if self.scope.all {
            return Ok(None);
        }
        let groups = self.groups_for(write);
        if groups.is_empty() {
            return Ok(Some(vec![]));
        }
        let ids: Vec<Uuid> = host_group_members::table.filter(host_group_members::group_id.eq_any(groups)).select(host_group_members::host_id).distinct().load(c)?;
        Ok(Some(ids))
    }

    /// Same as [`host_ids`](Self::host_ids), as a set for in-memory filtering.
    pub fn host_set(&self, c: &mut PgConnection, write: bool) -> ApiResult<Option<HashSet<Uuid>>> {
        Ok(self.host_ids(c, write)?.map(|v| v.into_iter().collect()))
    }

    pub fn can_see_host(&self, c: &mut PgConnection, host: Uuid, write: bool) -> ApiResult<bool> {
        if self.scope.all {
            return Ok(true);
        }
        let groups = self.groups_for(write);
        if groups.is_empty() {
            return Ok(false);
        }
        let n: i64 = host_group_members::table.filter(host_group_members::host_id.eq(host)).filter(host_group_members::group_id.eq_any(groups)).count().get_result(c)?;
        Ok(n > 0)
    }

    /// 404 when the host is not visible; 403 when it is visible but a change needs `write` and there is only `read`.
    pub fn check_host(&self, c: &mut PgConnection, host: Uuid, write: bool) -> ApiResult<()> {
        if self.scope.all {
            return Ok(());
        }
        if !self.can_see_host(c, host, false)? {
            return Err(ApiError::NotFound("host"));
        }
        if write && !self.can_see_host(c, host, true)? {
            return Err(ApiError::forbidden("your role has read-only access to this host's groups"));
        }
        Ok(())
    }

    /// The same check for a task (404 "task" when its host is not visible).
    pub fn check_task(&self, c: &mut PgConnection, task: Uuid, write: bool) -> ApiResult<()> {
        if self.scope.all {
            return Ok(());
        }
        let host: Uuid = tasks::table.find(task).select(tasks::host_id).first(c).map_err(|_| ApiError::NotFound("task"))?;
        self.check_host(c, host, write).map_err(|e| match e {
            ApiError::NotFound(_) => ApiError::NotFound("task"),
            e => e,
        })
    }

    /// 404 when the group is not visible, 403 when it is only readable and `write` is asked.
    pub fn check_group(&self, group: Uuid, write: bool) -> ApiResult<()> {
        if !self.group_visible(group) {
            return Err(ApiError::NotFound("group"));
        }
        if write && !self.group_writable(group) {
            return Err(ApiError::forbidden("your role has read-only access to this group"));
        }
        Ok(())
    }
}
