-- Two-factor authentication (TOTP, RFC 6238) for local accounts.
ALTER TABLE users
  ADD COLUMN totp_secret TEXT,                                  -- AES-256-GCM sealed (base64); never plaintext
  ADD COLUMN totp_enabled BOOLEAN NOT NULL DEFAULT false,       -- false while the enrolment is not confirmed
  ADD COLUMN totp_recovery JSONB NOT NULL DEFAULT '[]'::jsonb,  -- HMAC-SHA256 of each unused single-use recovery code
  ADD COLUMN totp_last_step BIGINT;                             -- last accepted 30 s time-step (replay protection)
