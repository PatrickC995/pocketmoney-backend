-- Households that adults belong to.
CREATE TABLE families (
    id UUID PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Adult accounts. Passwords are stored as hashes.
CREATE TABLE users (
    id UUID PRIMARY KEY,
    family_id UUID NOT NULL,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(254) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(30) NOT NULL DEFAULT 'ADULT',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT fk_users_family
        FOREIGN KEY (family_id) REFERENCES families (id),

    CONSTRAINT chk_users_role
        CHECK (role IN ('FAMILY_OWNER', 'ADULT'))
);

-- Prevent accounts whose email addresses differ only by letter case.
CREATE UNIQUE INDEX uq_users_email_lower
    ON users (LOWER(email));

CREATE INDEX idx_users_family_id
    ON users (family_id);

-- Each successful sign-in creates a session.
CREATE TABLE auth_sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,

    CONSTRAINT fk_auth_sessions_user
        FOREIGN KEY (user_id) REFERENCES users (id),

    CONSTRAINT chk_auth_sessions_expiry
        CHECK (expires_at > created_at)
);

CREATE INDEX idx_auth_sessions_user_id
    ON auth_sessions (user_id);

-- Store SHA-256 hashes of refresh tokens, never the raw tokens.
CREATE TABLE refresh_tokens (
    id UUID PRIMARY KEY,
    session_id UUID NOT NULL,
    token_hash CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,

    CONSTRAINT fk_refresh_tokens_session
        FOREIGN KEY (session_id) REFERENCES auth_sessions (id),

    CONSTRAINT uq_refresh_tokens_hash
        UNIQUE (token_hash),

    CONSTRAINT chk_refresh_tokens_expiry
        CHECK (expires_at > created_at)
);

CREATE INDEX idx_refresh_tokens_session_id
    ON refresh_tokens (session_id);