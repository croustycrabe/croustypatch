ALTER TABLE users
  DROP COLUMN totp_secret,
  DROP COLUMN totp_enabled,
  DROP COLUMN totp_recovery,
  DROP COLUMN totp_last_step;
