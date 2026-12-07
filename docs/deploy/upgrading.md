# 升級指南

以下指令都在 `deploy/` 目錄執行。

## 升級步驟

1. **先備份**（見 [backup-restore.md](backup-restore.md)）：

```bash
./backup.sh
```

2. 取得新版程式：

```bash
git pull
```

3. 重新建置並啟動：

```bash
docker compose up -d --build
```

4. 確認：

```bash
docker compose ps
```

```bash
docker compose logs --tail 50 server
```

升級期間伺服器會中斷幾秒到幾十秒。App 在這段時間的變更會留在裝置上，伺服器回來後自動補送，不需要通知使用者。

## 資料庫結構

伺服器每次啟動都會自動套用還沒執行過的資料庫遷移（`migrations/`），不需要手動操作。遷移在交易內執行：失敗時資料庫維持原狀，伺服器不會啟動，錯誤會出現在 `docker compose logs server`。

想把「套用遷移」與「啟動服務」分開（例如先確認遷移成功再切換）：

```bash
docker compose run --rm server migrate
```

## 退回舊版本

**不支援直接降版。** 新版的遷移可能改變資料表，舊版程式不認得。要退回時：

1. `git checkout <舊版本>`；
2. 照 [backup-restore.md](backup-restore.md) 還原**升級前**的備份；
3. `docker compose up -d --build`。

所以升級前的那一份備份一定要留著，直到確認新版運作正常。

**若不還原備份、而是用 goose 把遷移降版**（不建議），請注意 `00012_device_sessions.sql`：舊版程式不認得 `devices.session_id`，也不檢查 access token 的 `sid`。降版後，已被重新登入取代、或已撤銷的 session 所簽發的 access token 只要還沒過期（預設 15 分鐘）就會重新有效。因此降版程序必須**輪替 access token 簽章金鑰**：`00012` 的 down 會刪除 `instance_settings` 裡儲存的簽章金鑰（舊版下次啟動時重新產生），使降版前簽發的所有 access token 立即失效，客戶端用 refresh token 換新；若你改用其他方式降版，請自行刪除該金鑰，或等所有 access token 過期（`SHINSOU_ACCESS_TOKEN_TTL`）後再讓舊版對外服務。

## 發布順序：新版 App 先，伺服器後

這一版伺服器改了完整拉取的協定（`sync/changes?since=0` 之後要帶游標 `pull`，最後一頁回 `pullCheckpoint`，並且要追趕，詳見 [sync-semantics.md](../spec/sync-semantics.md) §8），**不提供舊版 App 的相容模式**。已經發布的舊版 App 不認得 `pullCursor`／`pullCheckpoint`：它每一頁都用上一頁的 `nextSince` 繼續拉，而完整拉取的最後一頁現在把 `nextSince` 設成 `startSeq`，遇到墓碑清理後的 floor 時，舊版 App 會一再收到 `410` 並重新完整拉取，**卡在完整重同步**，無法完成同步。

所以請照這個順序：

1. **先發布新版 App**（認得游標、checkpoint 與追趕的版本），等使用者更新到足夠的比例；
2. **再升級伺服器**。新版 App 預期對舊伺服器仍可運作（舊伺服器不回游標時，App 應照一般增量拉取；此行為由 App 端負責）。

如果必須先升級伺服器：舊版 App 的使用者在更新 App 之前無法完成完整拉取（已同步完成、只做增量的裝置不受影響，直到下一次需要完整拉取，例如 `410` 之後、換新裝置、重新登入）；更新 App 後即恢復。伺服器端沒有設定可以關閉這個行為。

另外，`SHINSOU_TOMBSTONE_RETENTION` 現在有 48 小時的下限（見 README），低於下限伺服器拒絕啟動，升級前請先檢查設定。

## 升級後網頁需要重新登入一次（網頁工作階段）

網頁登入狀態改成伺服器端的**網頁工作階段**（不輪替的 `__Host-shinsou_session` cookie，見 [web.md](../spec/web.md) §1）。`00015_web_sessions.sql` 建立 `web_sessions` 資料表，並刪除舊的網頁 refresh token。**升級前就已登入的網頁**，升級後第一次載入頁面時 `/web/refresh` 只看到舊的 `shinsou_refresh` cookie，回 `401 session_expired` 並清除它，頁面顯示登入畫面，使用者要重新登入一次。**裝置不會被撤銷**：同一個瀏覽器重新登入時沿用原本的裝置與 `syncDeviceId`。migration 會刪除所有屬於網頁裝置（`platform = 'web'`）的 refresh token，包含 `00014` 之前建立、沒有 `channel` 的列，這些舊的瀏覽器憑證不能再用原生的 `/auth/refresh` 換發；App 的 refresh token 不受影響。從此原生端點不接受 `device.platform = web`（`422`）。原生 App 完全不受影響。不需要任何手動步驟。

新增設定 `SHINSOU_WEB_SESSION_IDLE`（預設 `168h`）與 `SHINSOU_WEB_SESSION_MAX`（預設 `720h`），規則見 README；網頁不再受 `SHINSOU_REFRESH_TOKEN_TTL` 與 `SHINSOU_REFRESH_GRACE` 影響。若以 HTTPS 反向代理對外服務，請確認 `SHINSOU_PUBLIC_URL` 是 `https://`，cookie 才會使用 `__Host-` 名稱。

## 看目前是哪個版本

```bash
docker compose exec server shinsou-server version
```

或打開 `https://你的網域/.well-known/shinsou` 看 `version` 欄位。版本字串在建置時決定；想讓它顯示 git 的版本，建置時帶上：

```bash
SHINSOU_VERSION=$(git describe --tags --always) docker compose up -d --build
```

## App 與伺服器的相容性

`/.well-known/shinsou` 的 `apiVersions` 標示伺服器支援的協定範圍。App 連線時會檢查；協定不相容時，App 會明確提示要更新哪一邊，不會默默同步出錯。一般來說先升級伺服器、再升級 App 最安全：伺服器會維持對舊版 App 的相容。

## 升級 PostgreSQL 大版本

`docker-compose.yml` 固定使用 `postgres:16`，小版本更新（16.x）只要 `docker compose pull db && docker compose up -d`。大版本（例如 16 → 17）的資料目錄不相容，要用傾印再還原的方式：

1. `./backup.sh`；
2. `docker compose down`；
3. 刪除資料 volume：`docker volume rm deploy_db-data`（**確認上一步的備份檔存在而且大小合理之後才做**）；
4. 把 `docker-compose.yml` 的映像改成新版本，`docker compose up -d db`；
5. 照 [backup-restore.md](backup-restore.md) 還原，再 `docker compose up -d`。
