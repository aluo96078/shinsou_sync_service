-- +goose Up
-- 近期驗證與新增 Passkey 的儀式綁定建立它的登入工作階段（devices.session_id，見 00012）與用途：同帳號的其他裝置
-- 不能拿別人的 ceremonyId 去完成。儀式只活 5 分鐘，升級時清掉進行中的 reauth / register。
delete from webauthn_ceremonies where kind in ('reauth', 'register');
alter table webauthn_ceremonies add column session_id uuid;
alter table webauthn_ceremonies add column intent text;

-- +goose Down
-- 綁定欄位移除前先刪掉依賴它的進行中儀式（沒有綁定就無法確認是誰的儀式）。
delete from webauthn_ceremonies where kind in ('reauth', 'register');
alter table webauthn_ceremonies drop column intent;
alter table webauthn_ceremonies drop column session_id;
