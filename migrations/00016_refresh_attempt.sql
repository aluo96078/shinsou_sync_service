-- +goose Up
-- The refresh attempt id of the first rotation of a token (SHA-256), so that a repeat of the same
-- attempt that arrives late is told apart from reuse (docs/spec/passkey.md section 16). It lives and
-- dies with its row; clearing the sealed child copy does not touch it.
alter table refresh_tokens add column rotated_attempt bytea
  check (rotated_attempt is null or octet_length(rotated_attempt) = 32);

-- +goose Down
alter table refresh_tokens drop column rotated_attempt;
