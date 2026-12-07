-- +goose Up
-- Server-side web sessions (docs/spec/web.md section 1): the browser holds one opaque cookie that
-- never rotates; /web/refresh trades it for an access token. Only the token's SHA-256 is stored.
create table web_sessions (
  token_hash   bytea primary key check (octet_length(token_hash) = 32),
  user_id      uuid not null references users(id) on delete cascade,
  device_id    uuid not null references devices(id) on delete cascade,
  session_id   uuid not null,
  created_at   timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  expires_at   timestamptz not null,
  -- the client's sign-in attempt id (optional): lets a client that lost the answer of its sign-in ask
  -- whether this session is the one its attempt made
  attempt_id   text check (attempt_id ~ '^[A-Za-z0-9_-]{16,64}$'),
  constraint web_sessions_device_key unique (device_id)
);
create index web_sessions_user_idx on web_sessions (user_id);
create index web_sessions_expiry_idx on web_sessions (expires_at);
-- Browsers signed in under the old design held a rotating refresh token in a cookie. Their rows are
-- gone: every row tagged 'web', and every row of a device whose platform is 'web' whatever its
-- channel says (rows from before 00014 have no channel, and a browser's row among them would
-- otherwise count as native and keep working at /auth/refresh). Devices are not revoked, so signing
-- in again reuses the browser's device. Rows of other devices with an unknown channel are the apps'
-- and stay.
delete from refresh_tokens where channel = 'web' or device_id in (select id from devices where platform = 'web');

-- +goose Down
drop table web_sessions;
