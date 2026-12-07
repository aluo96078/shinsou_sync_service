-- +goose Up
-- App 交接新增 reauth intent（docs/spec/passkey.md 第 10 節）：以網頁上的 Passkey 斷言確認帳號。
alter table app_auth_codes drop constraint app_auth_codes_intent_check;
alter table app_auth_codes add constraint app_auth_codes_intent_check
    check (intent in ('login', 'register', 'enroll', 'prf', 'reauth'));

-- +goose Down
delete from app_auth_codes where intent = 'reauth';
alter table app_auth_codes drop constraint app_auth_codes_intent_check;
alter table app_auth_codes add constraint app_auth_codes_intent_check
    check (intent in ('login', 'register', 'enroll', 'prf'));
