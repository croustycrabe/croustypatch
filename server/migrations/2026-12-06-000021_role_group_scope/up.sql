-- Roles scoped to machine groups. `all_groups` (the default, and what every role had so far) sees every host; a role
-- with all_groups = false sees only the hosts that belong to a group it holds a grant on. 'write' implies 'read'.
ALTER TABLE roles ADD COLUMN all_groups BOOLEAN NOT NULL DEFAULT true;

CREATE TABLE role_group_access (
  role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  group_id UUID NOT NULL REFERENCES host_groups(id) ON DELETE CASCADE,
  access TEXT NOT NULL CHECK (access IN ('read', 'write')),
  PRIMARY KEY (role_id, group_id)
);
CREATE INDEX role_group_access_group_idx ON role_group_access(group_id);
