-- +goose Up
-- Passkey（WebAuthn）登入與只用 Passkey 的帳號。設計見 docs/spec/passkey.md。

-- 隨機 64 bytes 的 WebAuthn user handle，第一次需要時才產生（既有帳號沒有）。
alter table users add column webauthn_user_handle bytea unique;
-- 只用 Passkey 的帳號沒有密碼。「至少保留一種登入方式」由服務層在交易內檢查。
alter table users alter column password_hash drop not null;

-- 近期驗證（reauth）：此裝置最後一次以密碼或 Passkey 完成驗證的時間，5 分鐘內有效。
alter table devices add column reauth_at timestamptz;

create table webauthn_credentials (
    id              uuid primary key,
    user_id         uuid not null references users(id) on delete cascade,
    credential_id   bytea not null unique,
    public_key      bytea not null,                 -- COSE 公鑰
    sign_count      bigint not null default 0,
    aaguid          uuid,                           -- 全零（未回報）時為 null
    transports      text[] not null default '{}',
    backup_eligible boolean not null,
    backup_state    boolean not null,
    prf_capable     boolean not null default false, -- 註冊時 clientExtensionResults.prf.enabled
    name            text not null,
    created_at      timestamptz not null default now(),
    last_used_at    timestamptz
);
create index webauthn_credentials_user_idx on webauthn_credentials (user_id);

-- 儀式（註冊、登入、近期驗證、註冊帳號）的挑戰與 session，5 分鐘到期，由 jobs 清理。
create table webauthn_ceremonies (
    id          uuid primary key,
    user_id     uuid references users(id) on delete cascade,
    kind        text not null check (kind in ('register', 'login', 'reauth', 'signup')),
    session     jsonb not null,
    expires_at  timestamptz not null
);
create index webauthn_ceremonies_expires_idx on webauthn_ceremonies (expires_at);

-- 瀏覽器交接的一次性授權碼（/app-auth，之後的階段才會使用）。
create table app_auth_codes (
    code_hash       bytea primary key,
    user_id         uuid not null references users(id) on delete cascade,
    code_challenge  text not null,
    redirect_uri    text not null,
    device          jsonb not null,
    intent          text not null,
    sealed_prf      bytea,
    expires_at      timestamptz not null,
    used_at         timestamptz
);
create index app_auth_codes_expires_idx on app_auth_codes (expires_at);

-- 管理員（或命令列）發出的一次性復原連結。只存雜湊。
create table account_recovery_tokens (
    token_hash  bytea primary key,
    user_id     uuid not null references users(id) on delete cascade,
    created_by  uuid references users(id) on delete set null,  -- 命令列發出時為 null
    created_at  timestamptz not null default now(),
    expires_at  timestamptz not null,
    used_at     timestamptz
);
create index account_recovery_tokens_user_idx on account_recovery_tokens (user_id, created_at desc);
create index account_recovery_tokens_expires_idx on account_recovery_tokens (expires_at);

-- +goose Down
-- 只用 Passkey 的帳號沒有密碼，降版後就無法登入：有這種帳號時拒絕降版。
-- +goose StatementBegin
do $$
begin
    if exists (select 1 from users where password_hash is null) then
        raise exception 'cannot roll back 00006: passkey-only accounts (no password) exist and could not sign in afterwards; give them a password first';
    end if;
end $$;
-- +goose StatementEnd
drop table account_recovery_tokens;
drop table app_auth_codes;
drop table webauthn_ceremonies;
drop table webauthn_credentials;
alter table devices drop column reauth_at;
alter table users alter column password_hash set not null;
alter table users drop column webauthn_user_handle;
