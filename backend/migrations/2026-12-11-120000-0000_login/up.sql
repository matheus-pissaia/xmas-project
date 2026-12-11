CREATE TABLE login_codes (
  id uuidv7 CONSTRAINT login_codes_pkey PRIMARY KEY,
  email non_empty_text NOT NULL CONSTRAINT login_codes_email_lower CHECK (email = lower(email)),
  ip non_empty_text NOT NULL,
  code sealed_sensitive NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  attempts non_negative_smallint NOT NULL CONSTRAINT login_codes_attempts_max CHECK (attempts <= 5),
  used_at TIMESTAMPTZ,
  CONSTRAINT login_codes_id_of_created_at CHECK (
    created_at >= uuid_extract_timestamp(id)
    AND created_at < uuid_extract_timestamp(id) + INTERVAL '1 millisecond'
  ),
  CONSTRAINT login_codes_expiry CHECK (expires_at = created_at + INTERVAL '10 minutes'),
  CONSTRAINT login_codes_used_while_live CHECK (
    used_at IS NULL OR (used_at >= created_at AND used_at < expires_at)
  )
);

CREATE INDEX login_codes_email_created_at ON login_codes (email, created_at);

CREATE INDEX login_codes_ip_created_at ON login_codes (ip, created_at);

CREATE INDEX login_codes_created_at ON login_codes (created_at);

CREATE TABLE login_sessions (
  id uuidv7 CONSTRAINT login_sessions_pkey PRIMARY KEY,
  token_hash BYTEA NOT NULL CONSTRAINT login_sessions_token_hash_unique UNIQUE,
  email non_empty_text NOT NULL CONSTRAINT login_sessions_email_lower CHECK (email = lower(email)),
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  CONSTRAINT login_sessions_token_hash_sha256 CHECK (LENGTH(token_hash) = 32),
  CONSTRAINT login_sessions_id_of_created_at CHECK (
    created_at >= uuid_extract_timestamp(id)
    AND created_at < uuid_extract_timestamp(id) + INTERVAL '1 millisecond'
  ),
  CONSTRAINT login_sessions_expiry CHECK (expires_at = created_at + INTERVAL '30 days')
);

CREATE INDEX login_sessions_expires_at ON login_sessions (expires_at);
