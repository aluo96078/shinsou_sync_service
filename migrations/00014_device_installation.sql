-- +goose Up
-- App 的穩定安裝身分（docs/spec/passkey.md §15）：同帳號同安裝重新登入時沿用同一列裝置。
alter table devices add column installation_id uuid;
-- SHA-256 of the app's installation secret (32 random bytes). A device is claimed again only with the
-- matching secret; the id alone proves nothing.
alter table devices add column installation_secret_hash bytea check (octet_length(installation_secret_hash) = 32);
-- Located by all three: different secrets of one installation id are different rows and never interfere.
create unique index devices_installation_key on devices (user_id, installation_id, installation_secret_hash) where installation_id is not null;

-- Refresh grace (docs/spec/passkey.md section 16): the hash of the token a rotation issued, and that
-- token encrypted (AES-GCM, key derived from the rotated token) so an idempotent retry can return the
-- same one. Removed when the child is first used or when the grace is over.
alter table refresh_tokens add column rotated_to bytea;
alter table refresh_tokens add column rotated_child bytea;
-- The channel the token family was issued through: 'web' (a browser cookie) or 'native' (an app). Null
-- (rows from before this column) counts as native. Checked on every refresh.
alter table refresh_tokens add column channel text check (channel in ('web', 'native'));
-- The token a child was rotated from (a primary key lookup, not a scan, clears the parent's sealed copy).
alter table refresh_tokens add column rotated_from bytea;
-- Finds the sealed copies that are past the grace.
create index refresh_tokens_sealed_idx on refresh_tokens (rotated_at) where rotated_child is not null;

-- +goose Down
drop index refresh_tokens_sealed_idx;
alter table refresh_tokens drop column rotated_from;
alter table refresh_tokens drop column channel;
alter table refresh_tokens drop column rotated_child;
alter table refresh_tokens drop column rotated_to;
drop index devices_installation_key;
alter table devices drop column installation_secret_hash;
alter table devices drop column installation_id;
