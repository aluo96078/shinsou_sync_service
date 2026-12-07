-- +goose Up
-- 交接碼綁定來源工作階段（簽發它的瀏覽器裝置與該次登入的 session id，見 00012）：來源登出、被撤銷、
-- 或同一裝置重新登入後，未兌換的碼不能再換 token。碼只活 60 秒，升級時直接清掉未兌換的舊碼。
delete from app_auth_codes;
alter table app_auth_codes add column source_device_id uuid not null references devices(id) on delete cascade;
alter table app_auth_codes add column source_session_id uuid not null;
create index app_auth_codes_source_idx on app_auth_codes (source_device_id);

-- +goose Down
-- 欄位移除前先刪掉綁定它的未兌換交接碼（它們已無法驗證來源）。
delete from app_auth_codes;
drop index app_auth_codes_source_idx;
alter table app_auth_codes drop column source_session_id;
alter table app_auth_codes drop column source_device_id;
