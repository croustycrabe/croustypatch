-- An enrolment token can be tied to one hostname (lowercase): a host reporting another name is refused. The name is
-- self-reported, so this guards against accidental reuse only; single use, short life and revocation are the protection.
ALTER TABLE enrollment_tokens ADD COLUMN hostname TEXT;
