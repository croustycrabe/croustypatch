-- AI review of one container's configuration (0.11, Docker advisor). Kept apart from host_packages.meta: every agent
-- inventory deletes and rewrites those rows, which would erase the review.
CREATE TABLE docker_ai_review (
  host_id UUID NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  container TEXT NOT NULL,
  review JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (host_id, container)
);
