-- +goose Up
-- 登入工作階段（session）：同一裝置（瀏覽器的 device cookie）重新登入會沿用裝置 UUID，但產生新的
-- session_id；access token 帶 sid，與裝置目前的 session_id 不同就失效。交接碼、passkey 儀式與近期驗證
-- 因此綁定的是「那一次登入」，不是裝置。裝置的同步識別（sync_device_id）不變。
-- 升級時既有的 access token 沒有 sid，會失效；refresh token 仍可換新（簽出帶 sid 的 token）。
alter table devices add column session_id uuid not null default gen_random_uuid();

-- +goose Down
-- 降版警告：舊版程式不認得 session_id，也不檢查 access token 的 sid，所以降版後，已被「重新登入」
-- 取代或已撤銷的 session 簽發的、尚未過期的 access token 會重新有效。這裡因此輪替 access token 簽章
-- 金鑰（刪除儲存的金鑰，伺服器下次啟動會重新產生），讓降版前簽發的 access token 全部失效；
-- 所有客戶端需用 refresh token 換新。降版程序見 docs/deploy/upgrading.md。
delete from instance_settings where key = 'jwt_signing_key';
alter table devices drop column session_id;
