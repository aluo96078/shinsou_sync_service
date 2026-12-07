-- +goose Up
-- 瀏覽器交接（docs/spec/passkey.md 第 10 節）：授權碼多記一個 credential_id（PRF 封裝對應的 Passkey），
-- intent 限定四種值。
alter table app_auth_codes add column credential_id bytea;
alter table app_auth_codes add constraint app_auth_codes_intent_check
    check (intent in ('login', 'register', 'enroll', 'prf'));

-- +goose Down
alter table app_auth_codes drop constraint app_auth_codes_intent_check;
alter table app_auth_codes drop column credential_id;
