-- Wazuh integration (0.11): vulnerability findings read from the Wazuh indexer, kept per host and package.
-- They are never merged into host_packages.cves (every agent inventory rewrites that column).
CREATE TABLE host_findings (
  host_id UUID NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  cve_id TEXT NOT NULL,
  package TEXT NOT NULL,
  installed_version TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  cvss DOUBLE PRECISION,
  summary TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'wazuh',
  first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (host_id, cve_id, package)
);
CREATE INDEX host_findings_cve_idx ON host_findings(cve_id);

-- Manual override of the Wazuh agent matching (agent.id in the indexer).
ALTER TABLE hosts ADD COLUMN wazuh_agent_id TEXT;
