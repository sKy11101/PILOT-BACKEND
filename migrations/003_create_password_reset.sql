BEGIN;

CREATE TABLE public.password_reset_tokens (
    user_id UUID PRIMARY KEY
        REFERENCES public.users(id)
        ON DELETE CASCADE,

    token_hash BYTEA NOT NULL UNIQUE
        CHECK (octet_length(token_hash) = 32),

    auth_version INTEGER NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    expires_at TIMESTAMPTZ NOT NULL,

    used_at TIMESTAMPTZ,

    CHECK (expires_at > created_at)
);

CREATE INDEX idx_password_reset_expiry
ON public.password_reset_tokens (expires_at);

COMMIT;
