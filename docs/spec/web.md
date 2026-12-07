# 規格：網頁前台、帳號管理與管理後台（P3）

HTTP 介面以 [`api/openapi.yaml`](../../api/openapi.yaml) 為準；本文件說明 OpenAPI 無法表達的行為。

## 1. 網頁工作階段

網頁前台使用**伺服器端的網頁工作階段**（web session）：瀏覽器只持有一個不透明、存活期間**不輪替**的 httpOnly cookie，頁面拿它向 `POST /web/refresh` 換 access token，可以重複呼叫，沒有重複使用偵測。原生 App 的 refresh token（會輪替，有 60 秒冪等寬限、`jti`、管道檢查，見 [passkey.md](passkey.md) §16）**不變**，也不再用於網頁。（2026-12 第十七輪起；取代舊的「`shinsou_refresh` cookie 存 refresh token、每次輪替」設計。舊設計下，多分頁或回應遺失時重放舊 cookie 會觸發重複使用偵測，撤銷整個裝置。）

### 1.1 Cookie

| Cookie | 內容與屬性 |
|---|---|
| `__Host-shinsou_session` | 網頁工作階段權杖：32 位元組亂數的 base64url（43 字元）。`HttpOnly`、`Secure`、`SameSite=Strict`、`Path=/`、不帶 `Domain`；`Max-Age` = 到絕對上限的剩餘秒數。存活期間值不變 |
| `__Host-shinsou_csrf` | CSRF 權杖，頁面可讀（非 HttpOnly）。值 `base64url(HMAC-SHA256(csrfKey, "web-session/v1:" ‖ 工作階段權杖))`，與工作階段同生同滅、同樣不變。`Secure`、`SameSite=Strict`、`Path=/`、同樣的 `Max-Age` |
| `shinsou_device` | 這個瀏覽器的裝置識別碼，規則不變（32 位元組亂數的 base64url；`HttpOnly`、`SameSite=Lax`、`Path=/api/v1/web`、`Max-Age` 400 天；登出時**不**清除） |

- **沒有 TLS 時的退路**：`__Host-` 前綴要求 `Secure`。當 `SHINSOU_PUBLIC_URL` 不是 `https://`，而且該請求本身也不是 TLS（區網、本機開發）時，改用 `shinsou_session`／`shinsou_csrf`：不帶 `Secure`，`Path=/api/v1/web`（csrf 為 `Path=/`），其他屬性相同。**有 TLS 時（`https://` 的公開網址，或 TLS 請求）伺服器只讀 `__Host-` 名稱**，無前綴的 `shinsou_session` 一律當作沒有：父網域或同級網站可以種下無前綴的 cookie（`__Host-` 前綴的 cookie 則不行），若也接受，攻擊者就能把受害者的瀏覽器登入成攻擊者自己的帳號。沒有 TLS 時讀無前綴名稱，不讀 `__Host-`。前端（`lib/cookies.ts`）同樣：頁面在 `https:` 只讀 `__Host-shinsou_csrf`，否則只讀 `shinsou_csrf`。同一個回應只設定其中一種。
- `csrfKey` 沿用 `instance_settings` 的 `web_csrf_key`。
- `SameSite=Strict`：從其他網站點連結進來時，那一次頁面導覽不帶 cookie，但頁面載入之後由頁面發出的 `fetch` 屬於同網站請求，照常帶 cookie。工作階段只由頁面的 JavaScript 使用，所以不受影響。

### 1.2 伺服器端紀錄（`web_sessions`）

- **紀錄內容**：每個工作階段一列。主鍵是權杖的 SHA-256（`token_hash`，權杖本身不落地，權杖有 256 位元熵，不需要加鹽）。其他欄位：`user_id`、`device_id`（該瀏覽器的裝置列）、`session_id`（建立當下的 `devices.session_id`）、`created_at`、`last_seen_at`、`expires_at`（絕對上限）。
- **一台裝置最多一列**（`device_id` 唯一）：瀏覽器在同一裝置上重新登入時，舊的列在同一個交易內刪除，再建立新的。
- **兩個上限**：
  - `SHINSOU_WEB_SESSION_IDLE`：閒置上限，預設 `168h`（7 天）。最小值為 `max(1h, 2 × SHINSOU_ACCESS_TOKEN_TTL)`。
  - `SHINSOU_WEB_SESSION_MAX`：絕對上限，預設 `720h`（30 天）。必須 ≥ 閒置上限，而且 ≤ `9600h`（400 天，瀏覽器 cookie 的上限）。

  違反任一條，伺服器拒絕啟動，並顯示錯誤訊息。
- **有效條件**：`now < expires_at`、`now < last_seen_at + idle`、使用者 `status = active`、裝置未撤銷、`devices.session_id = web_sessions.session_id`、裝置 `platform = web`。任一不成立就是無效。
- **滑動更新節流**：`/web/refresh` 成功時，只有在 `now − last_seen_at ≥ min(5m, idle / 4)` 時才執行條件式 `UPDATE … SET last_seen_at = now() WHERE token_hash = $1 AND last_seen_at < now() − interval`，其餘請求只讀不寫。因此閒置判斷最多誤差一個節流間隔（偏向寬鬆）。絕對上限不會因此延長。
- **背景清理**：`GCWebSessions` 與其他工作同一個排程（`SHINSOU_JOB_INTERVAL`），刪除已超過任一上限的列。邏輯上，過期的判斷在每次請求當下進行，不依賴這個清理工作。

### 1.3 端點

- **建立工作階段**：`/web/register`、`/web/login`、`/web/passkey/verify`、`/web/register/passkey/verify` 成功時，在建立 session 的同一個交易（§13 鎖序：`users → devices → web_sessions`）內寫入 `web_sessions`，並設定 `__Host-shinsou_session` 與 `__Host-shinsou_csrf`。同時以 `Max-Age=0` 清除舊設計的 `shinsou_refresh`（`Path=/api/v1/web`）與 `shinsou_csrf`（`Path=/`）。這些端點**不再**簽發 refresh token，回應 body 不變（`WebSession`）。
- **`POST /web/refresh`（換 access token）**：
  - 需要工作階段 cookie 與 `X-CSRF-Token`（等於由 cookie 重算的值，以固定時間比較；不符回 `403 csrf_failed`）。
  - 成功回 `200 WebTokens`，**不寫任何 cookie**。
  - 同一個 cookie 可以任意次數、並行地呼叫，每次都簽一個新的 access token（各有自己的 `jti`，`sid` = 目前的 `session_id`）。沒有重複使用偵測，也不撤銷裝置。
  - 無效、過期或沒有 cookie：`401 unauthorized`（過期時為 `401 session_expired`），並刪除該列（如果存在）。**`/web/refresh` 的任何結果（成功或任何錯誤）都不寫、不清工作階段與 csrf cookie**：一個慢的回應可能在瀏覽器已經用新帳號登入之後才到達，若它清 cookie，就會把新的登入抹掉。被拒絕的用戶端自行視為已登出；cookie 由下一次登入覆寫，或由登出清除。（只帶舊設計的 `shinsou_refresh` 時，回應會清除那個舊 cookie，它不是工作階段 cookie。）前端另以**登入世代**防護：請求發出時記下世代，回應到達時世代已變（期間登入、登出或換了身分）就丟棄這個回應，不採用也不處理它的錯誤。
  - 只帶舊的 `shinsou_refresh` cookie：`401 session_expired`，清除舊 cookie（見 §1.5）。
  - 與 `/web/login` 等共用每個 IP 的限流。
- **`POST /web/logout`**：
  - 帶工作階段 cookie 時需要 `X-CSRF-Token`。
  - 在一個交易內刪除該 `web_sessions` 列，並撤銷該裝置（原本的登出語意）。
  - 選填 body `{"sessionId"}` 的規則不變：不等於目前的 session 時什麼都不做，保留 cookie，回 204。
  - 一律回 204，清除兩個 cookie（兩種名稱）。
- **`/web/reauth`、`/web/app-auth/complete` 等用 Bearer 的端點不變**：它們本來就用 access token。
- 原生的 `POST /auth/refresh` **不接受**網頁工作階段權杖：格式不同，查不到就回 `401 unauthorized`，不撤銷任何東西。`/web/refresh` 也不接受 refresh token。`refresh_tokens.channel = 'web'` 從此不再產生。

### 1.4 撤銷

`web_sessions` 的刪除一律與觸發它的寫入**在同一個交易**內完成，並在鎖住 `devices` 列之後進行：

| 事件 | 網頁工作階段 |
|---|---|
| `/web/logout` | 刪除自己的列，裝置撤銷 |
| 同一瀏覽器重新登入（`claimDevice`，新的 `session_id`） | 舊列刪除，建立新列 |
| 另一瀏覽器登入時帶著別的裝置的工作階段 cookie（原「取代」規則） | 該 cookie 所屬裝置登出，它的列刪除。**與新的登入在同一個交易內完成**：鎖序 `users → devices（依 id 排序，一次鎖住瀏覽器自己的裝置與被取代的裝置）→ web_sessions`；撤銷失敗時整筆登入回滾（不建立新的工作階段、也不撤銷舊的），兩個瀏覽器互相取代時不會死結 |
| `DELETE /devices/{id}`、`RevokeUserDevices`（管理員登出或刪除使用者、停權、重設密碼、復原連結） | 受影響裝置的列全部刪除 |
| `PUT /me/password`（變更或設定） | 其他裝置的列刪除（其他裝置被登出）；呼叫者自己的列保留 |
| `DELETE /me/password`、新增或刪除 Passkey | 不登出其他裝置，所以不影響任何列（與原生相同） |
| E2EE 的 epoch 變更、轉換、重設 | 不影響（驗證身分與 E2EE 狀態無關；頁面的 AMK 只在記憶體，epoch 改變時由 E2EE 流程鎖回去） |
| 帳號刪除 | `ON DELETE CASCADE` |

即使 `web_sessions` 列已刪除，已簽出的 access token 仍有效到它自己到期（≤ `SHINSOU_ACCESS_TOKEN_TTL`），除非 `session_id` 也被改變或裝置被撤銷（`sid` 驗證）。上表中凡是撤銷裝置的情況，access token 都會立即失效。

### 1.5 CSRF 與來源檢查

- 所有讀取工作階段 cookie 的狀態改變端點（`/web/refresh`、`/web/logout`）都要求 `X-CSRF-Token`（double submit；cookie 值不變，所以多個分頁讀到的都相同）。
- 所有 `/api/v1/web/*` 端點檢查 `Origin`：有 `Origin` 標頭時，必須等於請求的 `Host`（同協定同主機）或 `SHINSOU_PUBLIC_URL` 的來源，否則回 `403 csrf_failed`。沒有 `Origin` 時，若 `Sec-Fetch-Site` 存在且不是 `same-origin`，也回 403；兩者都沒有就放行（交給 CSRF 權杖把關）。
- `SameSite=Strict` 與 `__Host-` 是另外的防線，不取代權杖檢查。

### 1.6 遷移：直接要求重新登入

- migration `00015_web_sessions.sql` 建立 `web_sessions`，並刪除 `refresh_tokens` 中 `channel = 'web'` 的列，**以及所有屬於 `platform = 'web'` 裝置的列**（不論 `channel`）：`00014` 之前建立的列沒有 `channel`，原生端點把它當 `native`，不刪的話舊的瀏覽器 refresh token 仍能在 `/auth/refresh` 換發。其他裝置（App）`channel` 為空的列保留。另外，`/auth/*` 等原生端點的 `device.platform` 不接受 `web`（`422 validation_failed`）：`web` 只由網頁端點給它自己的裝置，原生客戶端不能自報。`web_sessions.attempt_id`（選填，見 §1.7）也在這個 migration。**裝置列不撤銷**，所以 `shinsou_device` 仍然有效，重新登入時沿用同一個裝置與 `syncDeviceId`。
- 升級後第一次載入頁面時，`/web/refresh` 只看到舊的 `shinsou_refresh`，回 `401 session_expired` 並清除舊 cookie，頁面顯示登入畫面（「為了更安全的登入方式，請重新登入一次」）。
- **不做自動轉換的理由**：
  1. 舊 cookie 是會輪替的 token。多個分頁可能各持不同世代的值，要轉換就必須保留整套輪替、寬限與重複使用判斷來分辨哪一個是「現行的」，這正是要移除的複雜度。
  2. 舊 cookie 的名稱與路徑（`Path=/api/v1/web`）和新 cookie 不同，轉換期間兩套 cookie 並存，增加錯誤組合。
  3. 上一次升級（管道欄位）已經要求網頁重新登入過；網頁工作階段可以低成本重建，原生 App 完全不受影響。

### 1.7 前端

- `/web/refresh` **不再需要跨分頁鎖**：任何分頁可以隨時呼叫，並行也沒問題，回應亂序也不會改寫 cookie。舊設計的「已知限制 1、2」（持鎖分頁被暫停導致 cookie 亂序、localStorage 租約沒有 compare-and-set）因此**不再適用**。
- 會改寫 cookie 的呼叫（`/web/login`、`/web/register`、passkey verify、`/web/logout`）仍經過 `lib/leaseLock.ts` 的鎖（Web Locks 優先，退回 localStorage 租約，規則不變：TTL 10 秒、等待上限 15 秒、逾時丟可重試的 `LeaseTimeoutError`、請求逾時 20 秒、只在請求結束後釋放），讓兩個分頁不會同時建立工作階段。
- 頁面從 `__Host-shinsou_csrf`（頁面是 `https:` 時）或 `shinsou_csrf`（否則）讀取 CSRF 權杖，不接受另一種名稱。
- **登入嘗試識別碼（`attemptId`）**：登入、註冊、passkey verify 的請求可以帶 client 產生的隨機 `attemptId`（16–64 個 `A-Za-z0-9_-`；其他值 422）。伺服器把它記在工作階段上（`web_sessions.attempt_id`），回應 body 與 `/web/refresh` 的 `attemptId` 回傳它。登入請求逾時、不知道伺服器有沒有處理時，前端用 `/web/refresh` 探測，**只有回傳的 `attemptId` 等於自己這次的才採用**（再讀 `/me`）；不相等（瀏覽器原本就有的舊 session、另一個分頁的登入）或沒有，都不採用，原錯誤照丟。
- `sessionReady` 遇到暫時性失敗時，規則不變：不記成結果，下一次呼叫與分頁重新可見時再試。
- **跨分頁身分檢查**：登入與 `/web/refresh` 回應都帶 `userId`、`sessionId`。前端記住本分頁登入時的兩者；refresh 回來任一不同（另一分頁登入了別的帳號，或同帳號重新登入）即視為身分改變：鎖定 vault、中止所有進行中的請求、**不重送原請求**、不採用新 token，清掉使用者並導向登入頁（顯示「帳號已在另一個分頁變更」說明）。
- 進行中的請求（含匯出下載的 body 讀取）在身分改變時一律中止。同分頁的登出、`clearSession`、換帳號或重新登入同樣會鎖 vault 並中止；請求在重送前與交付結果前都要核對發出時的身分（userId＋sessionId），不符就丟棄結果並丟 AbortError。
- `/app-auth` 的 `device` 參數擷取（`lib/handoffCapture.ts`）不需要鎖，規則不變。

### 1.8 其他（不變）

- `/web/register`、`/web/login` 建立的裝置 `platform` 固定為 `web`。`deviceName` 省略時由 `User-Agent` 推導（例如 `Chrome on macOS`），推導不出來時用 `Web browser`。
- 同一個瀏覽器只對應一個裝置：成功登入時設定（或延長）`shinsou_device`，裝置的 `syncDeviceId` 由它推導（`web-` 加上 SHA-256 的前 6 個位元組）。
  - 同一個帳號再次從這個瀏覽器登入時，沿用原本的裝置（更新名稱與最後上線時間），先前的工作階段失效。
  - 裝置若已登出，以新的裝置 id 取代舊紀錄，登出前發出的 access token 不會復活。
  - 清除 cookie 或使用無痕視窗的瀏覽器，視為新的裝置。
- `/web/register`、`/web/login` 的請求若帶著工作階段 cookie，登入成功後，該 cookie 所屬的裝置（不是這次登入的裝置時）會被登出：瀏覽器原本的工作階段已被取代。

### 1.9 測試要點（給實作者）

- **cookie 屬性**：
  - HTTPS 時是 `__Host-` 名稱，帶 `Secure; HttpOnly; SameSite=Strict; Path=/`、不帶 `Domain`。
  - HTTP 退路的名稱與屬性。
  - 兩種名稱並存時以 `__Host-` 為準。
- **`/web/refresh`**：
  - 同一個 cookie 連續與並行 20 次都是 200；每次的 access token 不同（`jti`）；cookie 不變（回應沒有 `Set-Cookie`）。
  - 裝置不被撤銷。
  - 舊的 access token 在到期前仍有效。
- **CSRF 與來源**：
  - 缺 `X-CSRF-Token` 或值錯：403。
  - 跨來源 `Origin`：403。
  - `Sec-Fetch-Site: cross-site` 且沒有 `Origin`：403。
- **閒置上限**：用假時鐘，超過閒置上限回 401 `session_expired` 並清 cookie；節流間隔內的 refresh 不寫 `last_seen_at`（觀察 `UPDATE` 次數）；間隔後會寫一次。
- **絕對上限**：持續使用也會在絕對上限時到期。
- **設定驗證**：閒置上限低於最小值、絕對上限小於閒置上限、絕對上限超過 400 天，都拒絕啟動。
- **撤銷**：§1.4 的每一列各一個測試（登出、重新登入、取代、`DELETE /devices`、停權、重設密碼、復原連結、改密碼（其他裝置）、刪除 Passkey（不影響）、E2EE 重設（不影響））。
- **管道邊界**：
  - 網頁工作階段權杖送到 `/auth/refresh`：401，不撤銷。
  - refresh token 放進工作階段 cookie 送到 `/web/refresh`：401，不撤銷。
  - 原生的寬限期、`jti`、管道測試全部照舊通過。
- **遷移**：
  - 只帶 `shinsou_refresh` 的請求：401 `session_expired`，清除舊 cookie。
  - 遷移後沒有 `channel = 'web'` 的 refresh 列。
  - 重新登入沿用同一個裝置 id 與 `syncDeviceId`。
- **web 前端（vitest）**：
  - refresh 不經過鎖，並行 refresh 都成功。
  - 登入類呼叫仍經過鎖。
  - 讀取 `__Host-shinsou_csrf` 與退路名稱。
  - 身分檢查與中止規則照舊。
- **並行**：refresh 與登出並行時，結果只會是「refresh 先成功，然後登出」或「refresh 回 401」，不會有登出之後仍能換到 access token 的情況（登出在交易內刪除列並撤銷裝置；refresh 的有效檢查在單一查詢內一起讀取 `web_sessions` 與 `devices`）。

### 1.10 Schema、端點與 Postman 變更清單

**Migration 草案**（`migrations/00015_web_sessions.sql`；00014 若仍未發佈，也可以併進 00014，由實作者決定，但 down 必須能單獨還原）：

```sql
-- +goose Up
create table web_sessions (
  token_hash   bytea primary key check (octet_length(token_hash) = 32),
  user_id      uuid not null references users(id) on delete cascade,
  device_id    uuid not null references devices(id) on delete cascade,
  session_id   uuid not null,
  created_at   timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  expires_at   timestamptz not null,
  constraint web_sessions_device_key unique (device_id)
);
create index web_sessions_user_idx on web_sessions (user_id);
create index web_sessions_expiry_idx on web_sessions (expires_at);
delete from refresh_tokens where channel = 'web';
-- +goose Down
drop table web_sessions;
```

**設定**：新增 `SHINSOU_WEB_SESSION_IDLE`（預設 `168h`）與 `SHINSOU_WEB_SESSION_MAX`（預設 `720h`），驗證規則見 §1.2。同步更新 `deploy/.env.example`、`deploy/docker-compose.yml`、`docs/deploy/self-hosting.md`，並在 `docs/deploy/upgrading.md` 註明「升級後網頁需要重新登入一次」。網頁不再受 `SHINSOU_REFRESH_TOKEN_TTL` 與 `SHINSOU_REFRESH_GRACE` 影響，兩者只作用於原生 App。

**端點**：

| 端點 | 變更 |
|---|---|
| `/web/register`、`/web/login`、`/web/passkey/verify`、`/web/register/passkey/verify` | 改設 `__Host-shinsou_session`／`__Host-shinsou_csrf`（或 HTTP 退路名稱）；清除舊 cookie；不再簽發 refresh token |
| `/web/refresh` | 只換 access token，不輪替、不寫 cookie；401 時清 cookie；新錯誤碼 `session_expired` |
| `/web/logout` | 讀工作階段 cookie；刪除列並撤銷裝置 |
| `WebTokens` | 新增選填欄位 `sessionExpiresAt`（unix 毫秒，絕對上限；頁面可以據此提示即將需要重新登入）。其餘不變 |
| `/auth/refresh`、`Tokens`、`refreshGraceSeconds` | 不變（只服務原生） |

**Postman**（`Web` 資料夾）：

- `Web register`、`Web login`、`Web passkey login verify`、`Web passkey signup verify`：測試腳本改為檢查 `shinsou_session`／`shinsou_csrf`。Postman 對 `http://` 的 `baseUrl` 走退路名稱；用 HTTPS 時是 `__Host-` 名稱。把 csrf 值存進集合變數。
- `Web refresh`：不再檢查 `Set-Cookie`；新增一個「連續送兩次都是 200、token 不同」的範例。
- 新增 `Web refresh (stale legacy cookie)`：手動帶 `shinsou_refresh`，期望 `401 session_expired`。
- `Web logout`：之後再送一次 `Web refresh`，期望 401。

## 2. 電子郵件

### 2.1 設定

| 變數 | 預設 | 說明 |
|---|---|---|
| `SHINSOU_SMTP_HOST` | 空 | 設定後才會寄信 |
| `SHINSOU_SMTP_PORT` | `587` | |
| `SHINSOU_SMTP_USERNAME`、`SHINSOU_SMTP_PASSWORD` | 空 | 都留空時不做 SMTP 驗證 |
| `SHINSOU_SMTP_FROM` | 空 | 寄件者，例如 `Shinsou <no-reply@example.com>`；設定 SMTP 時必填 |
| `SHINSOU_SMTP_TLS` | `starttls` | `starttls`、`implicit`（465）或 `none` |

- 「可寄信」＝ `SHINSOU_SMTP_HOST` 與 `SHINSOU_SMTP_FROM` 都有值。此時 `SHINSOU_PUBLIC_URL` 必填（信中的連結需要它），否則啟動失敗。
- `SHINSOU_EMAIL_VERIFICATION` 未設定時的預設值：可寄信且 `SHINSOU_REGISTRATION=open` 時為 `required`，其餘為 `disabled`。
- 政策為 `required` 但不可寄信：啟動失敗（環境變數）或 `409 email_unavailable`（管理後台）。
- 實例資訊的 `features.email` 反映「可寄信」。

### 2.2 權杖

- 32 位元組亂數，以 base64url 表示；資料庫只存 SHA-256。
- 驗證信有效 48 小時，重設密碼信有效 1 小時，都只能使用一次。
- 連結把權杖放在 **URL fragment**，不會送到伺服器，也不會進日誌：
  - `<PUBLIC_URL>/verify-email#token=<token>`
  - `<PUBLIC_URL>/reset-password#token=<token>`
- 每個帳號、每種用途 60 秒內只寄一封。`POST /me/email/verification` 在冷卻中回 `429 rate_limited`（附 `Retry-After`）；`POST /auth/password/forgot` 在冷卻中靜默略過。
- 信件是純文字，同一封信含繁體中文與英文。
- 寄信一律在背景進行（有上限的佇列，滿了就丟棄並記錄日誌），請求不等待 SMTP：回應時間不會透露信箱是否存在，寄信失敗也只記錄日誌、不影響請求結果。
- 過期超過 7 天的權杖由背景工作清除。

### 2.3 流程

- **註冊**：政策為 `required` 時 `email` 必填（`422 email_required`）。政策不是 `disabled`、帳號有信箱且可寄信時，註冊後寄出驗證信。以設定碼建立的管理員也一樣寄信，但不受第 3 節的限制。
- **驗證**（`POST /auth/email/verify`）：權杖有效，且帳號目前的信箱仍等於寄信時的信箱 → 標記已驗證。權杖無效、過期或信箱已變更 → `400 invalid_token`。同一權杖重複送出、而該信箱已是驗證狀態時回 `204`（使用者重複點連結）。
- **重寄**（`POST /me/email/verification`）：帳號沒有信箱 → `422 email_required`；已驗證 → `409 conflict`；不可寄信 → `409 email_unavailable`。
- **變更信箱**（`PUT /me/email`）：需要目前的密碼（錯誤回 `401 invalid_credentials`）。新信箱一律變回未驗證，該帳號尚未使用的驗證與重設密碼權杖全部作廢，並依註冊的同樣條件寄驗證信；會寄信時同樣受 60 秒冷卻限制，冷卻中回 `429 rate_limited`（附 `Retry-After`），信箱不變。信箱沒有變化時不做任何事。`null` 表示移除信箱；政策為 `required` 時拒絕（`422 email_required`）。信箱已被使用 → `409 email_taken`。
- **忘記密碼**（`POST /auth/password/forgot`）：不可寄信 → `409 email_unavailable`；其餘一律 `204`，不透露信箱是否存在。只寄給已驗證的信箱；政策為 `disabled` 時也寄給未驗證的信箱。停用中的帳號不寄。
- **重設密碼**（`POST /auth/password/reset`）：權杖有效 → 設定新密碼、登出所有裝置、作廢該帳號其餘的重設權杖；信箱仍等於寄信時的信箱時，順便標記為已驗證。否則 `400 invalid_token`。

## 3. 信箱驗證限制

實例政策為 `required` 時，**信箱未驗證且不是管理員**的帳號呼叫下列端點會得到 `403 email_unverified`：

- `/api/v1/sync/*`（推送、拉取、串流）
- `/api/v1/library`、`/api/v1/library/{key}`、`/api/v1/categories`
- `/api/v1/me/export`

帳號管理端點（`/me`、`/me/usage`、`/me/password`、`/me/email`、`/me/email/verification`、`/me/delete`、`/devices`、登出）不受限制，使用者才能完成驗證或離開。政策由 `required` 改為其他值後，限制立即解除。

## 4. 實例設定

`name`、`description`、`registration`、`emailVerification`、`termsUrl`、`privacyUrl`、`contact` 可由管理員在執行期間覆寫。

- 分享（`sharing`）、評論（`reviews`）與訪客瀏覽（`visitorBrowsing`）三個開關同樣可在管理後台覆寫，值為 `enabled` 或 `disabled`；規則見 [sharing.md](sharing.md) 與 [reviews.md](reviews.md)。後台在評論關閉時停用訪客瀏覽的選項。
- 環境變數提供預設值；覆寫值存於 `instance_settings`（鍵 `name`、`description`、`registration`、`email_verification`、`terms_url`、`privacy_url`、`contact`），存在時優先。`PATCH /admin/settings` 對某個鍵送 `null` 即刪除覆寫、回到預設。
- 伺服器在記憶體中保存目前的有效值，啟動時載入、每次 `PATCH` 後更新；註冊、驗證政策與實例資訊都讀這份有效值，變更立即生效，不需重啟。（伺服器是單一行程，與即時通知相同的前提。）
- 驗證：`name` 1–80 字元；`description` 最多 500；`termsUrl`、`privacyUrl` 必須是 `http(s)://` 絕對網址、最長 2048，空字串視為「無」；`contact` 最長 200。
- 每次變更寫入 `audit_log`（`settings.update`，`detail` 記錄變更的鍵與新值）。
- 實例資訊的 `setupPending` 在尚無管理員時為 `true`，前台據此顯示設定碼欄位。

## 5. 書庫檢視

唯讀；資料全部來自同步記錄（[records.md](records.md)）。伺服器**不驗證欄位語意**，所以這些端點必須容忍任何形狀的欄位值：型別不符的欄位視為不存在，絕不可因此回 500（SQL 中不可直接把 JSON 轉型，先以 `jsonb_typeof` 判斷）。

- 只列出未刪除的 `library` 記錄。
- `title`：`customTitle`（非空字串）→ 作品描述的標題 → 記錄的 `title`（`local:` 條目）→ 空字串。`author`、`contentKind` 同理取作品描述或記錄欄位。
- `progression`、`currentUnitRemoteId` 來自同鍵、未刪除的 `progress` 記錄；`lastReadAt` 來自同鍵、未刪除的 `history` 記錄。
- `trackedUnits`、`readUnits`：同一作品、未刪除的 `unit` 記錄數，以及其中 `read` 為 `true` 的數量。`local:` 條目為 0。
- `q`：對上述 `title` 與 `author` 做不分大小寫的子字串比對（`%`、`_` 視為一般字元）。
- `category`：`categoryIds` 含該鍵；`default` 表示 `categoryIds` 不存在或為空陣列。
- `archived`：`exclude`（預設）、`include`、`only`。
- `sort`：`recent`＝`lastReadAt`、`addedAt`、記錄更新時間三者取第一個存在的值，新的在前；`title`＝標題不分大小寫遞增；`added`＝`addedAt` 新的在前（沒有的排最後）。相同時以 `key` 排序，分頁才穩定。
- `GET /library/{key}` 的 `units` 依更新時間新的在前，最多 5000 筆。
- `GET /categories` 列出未刪除的 `category` 記錄，依 `order`、`name` 排序；`name` 不是字串時用空字串，`order` 不是數字時用 0。

## 6. 帳號

- `GET /me/usage`：`total` 是全部記錄數（含墓碑，與配額計算一致）；`quota` 是該帳號的上限（個人設定優先，否則實例預設；不限時為 `null`）；`byKind` 一律列出全部八種 kind，值為未刪除的筆數。
- `GET /me/export`：在同一個唯讀交易中串流輸出，包含墓碑；`works` 只含這些記錄參照到的作品。
- `POST /me/delete`：需要目前的密碼。刪除帳號會連帶刪除裝置、權杖與同步記錄；共用的作品描述保留。唯一的啟用中管理員不可刪除自己（`409 last_admin`）。寫入 `audit_log`（`account.delete`，`detail.username`）。

## 7. 管理後台

所有 `/api/v1/admin/*` 端點要求角色為 `admin`，否則 `403 forbidden`。角色以資料庫目前的值為準。

- **最後一位管理員**：把最後一位「啟用中」的管理員降級、停權或刪除一律回 `409 last_admin`；檢查與變更在同一個交易中進行，並鎖定管理員列，避免兩個請求同時通過。
- **停權**（`status = suspended`）會同時登出該使用者的所有裝置。
- `recordQuota`：`null` 清除個人設定；`0` 表示不限。
- `emailVerified = true` 但帳號沒有信箱 → `422 validation_failed`。
- 邀請碼：明碼只在建立時回傳一次，資料庫只存雜湊。`expiresInHours` 省略或 `null` 表示不過期。列表依建立時間新的在前，含已用完與已過期的。
- 稽核紀錄的 `action`：`user.update`、`user.delete`、`user.sign_out`、`invite.create`、`invite.delete`、`settings.update`、`account.delete`、`user.admin_bootstrap`、`user.set_role`（命令列）。Passkey 與復原相關的 action 見 `docs/spec/passkey.md` 第 7 節。`detail` 不可包含密碼、權杖或邀請碼明碼。

## 8. 內嵌前台

- 前台是 `web/` 下的 Vue 3 + Vite + TypeScript 單頁應用，`npm run build` 輸出到 `web/dist`，以 `go:embed` 編進伺服器執行檔。`web/dist/.gitkeep` 進版控，讓沒有建置前台時 Go 仍可編譯。
- 伺服器對非 `/api/`、非 `/.well-known/`、非 `/healthz` 的 `GET`／`HEAD`：檔案存在就回檔案，否則回 `index.html`（由前端路由處理）；`/assets/` 下不存在的檔案例外，回 `404 not_found`，避免過期的腳本網址拿到 HTML。`/api/` 下不存在的路徑仍回 JSON 的 `404 not_found`。
- 快取：`/assets/` 下檔名含雜湊的檔案 `Cache-Control: public, max-age=31536000, immutable`；`index.html` 與其他檔案 `no-cache`。
- 沒有建置前台（`dist` 內沒有 `index.html`）時，這些路徑回 `404 not_found`，訊息說明此版本未包含網頁前台。
- 前台回應附加：
  - `Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; img-src 'self' https: data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: no-referrer`
- 前端路由（評論相關）：`/works/<作品雜湊>` 作品頁與評論；`/reviews` 我的評論（`features.reviews` 為 `true` 時才出現在導覽列）；`/mod` 評論管理（角色 `moderator`、`admin` 才有導覽項目，其他人看到找不到頁面）。作品頁是唯一不強制登入的路由：未登入時，只有 `features.visitorBrowsing` 為 `true` 才能進入（唯讀，並提示登入），否則導向登入頁。書庫條目頁在 `features.reviews` 為 `true` 時顯示「評論」連結。
- 封面圖片直接由瀏覽器向來源載入（`referrerpolicy="no-referrer"`），伺服器不代抓；載入失敗時顯示預留圖。

## 9. Passkey、復原、App 交接與網頁端的 E2EE

- **登入與註冊**：登入頁有「使用 Passkey 登入」按鈕，並在支援時啟動 conditional UI（帳號欄位 `autocomplete="username webauthn"`，離開頁面時取消等待中的儀式）。註冊頁在 `features.passwordless` 開啟且瀏覽器支援 WebAuthn 時，多一個「只用 Passkey」選項（同樣套用邀請碼與設定碼）。瀏覽器有 `PublicKeyCredential.parse…FromJSON` 時直接使用，否則退回 `@simplewebauthn/browser`（3 個 PRF 相關欄位自行轉換）。
- **帳號頁**：Passkey 清單（改名、刪除、「可解鎖加密」標記）、新增 Passkey、設定／移除密碼、E2EE 狀態與 keyring 解鎖方式。敏感操作遇到 `403 reauth_required` 時，全域的確認對話框（密碼或 Passkey，只用 Passkey 的帳號只有 Passkey）通過後自動重試一次。
- **`/recover`**：管理員復原連結（`#token=`，與重設密碼相同地讀取後從網址列移除），呼叫 `POST /api/v1/auth/recovery/redeem`。管理後台的使用者列表有「復原連結」按鈕，連結只顯示一次。
- **`/app-auth`**：App 的瀏覽器交接頁，見 `passkey.md` 第 10 節。頁面嚴格檢查查詢參數（`client`、`intent`、`redirect_uri` 白名單、`code_challenge`、`state`、`device`、`epk`），不合格就不做任何事；顯示要求的 App／裝置、伺服器來源與要求內容；PRF 相關流程明示網頁信任限制並要求使用者勾選。只會導向通過白名單的 `redirect_uri`。在頁面內登入會在這個瀏覽器建立一般的網頁工作階段與裝置。
- **管理設定**：`passkeys`、`passwordless`、`e2ee`、`e2eeBlinding`、`e2eeSocial`。把 `e2ee` 改成 `required`（`409 confirmation_required`）與把 `passkeys` 改成 `disabled`（`409 passkey_only_users_exist`）時，後台先顯示受影響帳號數並要求勾選確認，再帶 `confirm` / `force` 重送。
- **加密帳號（W1、W2）**：書庫與分類頁不呼叫伺服器的 `/library*`、`/categories`（會回 `409 e2ee_account`），改顯示「此帳號已加密」與「在此瀏覽器解鎖」。解鎖方式：復原金鑰、密語（argon2id，NFC 正規化，參數取自 wrap）、有 PRF wrap 的 Passkey（PRF salt 由 `POST /web/reauth/options` 的 `prf.eval` 取得，輸出只在記憶體內使用）。實作在 `web/src/e2ee/`（`libsodium-wrappers-sumo`，逐位元組對照 `e2ee.md` 與 `api/vectors/e2ee.json`）。
  - AMK 只存在模組變數（記憶體）：不寫入 localStorage／sessionStorage／IndexedDB／cookie，重新整理或登出就鎖回去。
  - **世代（generation）與帳號歸屬**：解鎖狀態與每一次同步執行都帶一個世代 token（使用者 id＋世代）。`lock`、`logout`、解鎖新金鑰與帳號切換（`session.user.id` 改變）都會遞增世代、清掉書庫快照與 `e2eeInfo`，並以 `AbortController` 中止進行中的請求；任何非同步結果（同步分頁、`GET /me/e2ee`、KDF／解鎖）寫回 store 前都比對世代，不符就丟棄，所以 A 帳號延遲完成的同步不會把 A 解密的書庫發布到 B 的 store。書庫快照記錄它的擁有者，`librarySource` 讀取前檢查它屬於目前的使用者與世代。
  - 同步請求帶 `Shinsou-E2EE-Epoch: <mode>:<epoch>`（`e2ee.md` §9）。收到 `409 e2ee_state_mismatch` 視同狀態已變：重讀 `GET /me/e2ee` 並鎖定，不做完整同步。
  - 解鎖後以 `Shinsou-E2EE: 1` 分頁拉取 `GET /api/v1/sync/changes`，在記憶體中解密欄位、合併（與伺服器相同的 LWW 規則），再於用戶端完成搜尋、排序、篩選與分頁（欄位解讀與 `internal/library` 一致）；盲化帳號用 `ident` 還原作品與記錄鍵。收到 `410` 時先比對錯誤內容的 `epoch`：與目前相信的不同，就重新讀取 `/me/e2ee` 並鎖定（不用舊金鑰做完整同步、不顯示空書庫）；相同才用 `since=0` 重新拉取。盲化帳號的書庫網址（`/library/{key}`）使用**盲化後的 wire key**，不使用標準作品雜湊，避免標準雜湊進入伺服器的存取日誌。
  - 加密帳號（`e2ee`、`e2ee_blinded`）的書庫搜尋字與分類只留在分頁記憶體，不寫進網址 query 或 history state；明文帳號維持寫在網址。收到 `409 e2ee_state_mismatch` 或帶新 epoch 的 `410` 時，先同步鎖定並清除 AMK 與快照、遞增世代，再讀取 `/me/e2ee`，回讀結果以世代檢查。接受分享時只有回應的 `addedToLibrary=true` 才顯示「已加入書庫」，否則只顯示「已接受」（由 App 之後自行加入）。
  - 近似之處：用戶端沒有伺服器的 `updated_at`，「最近」排序的最後備援改用各欄位時鐘的最大毫秒值；標題排序以小寫比較，非 ASCII 字元的順序可能與資料庫的排序規則不同。
  - 啟用、停用、輪替金鑰與設定密語只在 App 進行；網頁只提供狀態、解鎖、鎖定，以及在解鎖後為 PRF Passkey 新增 `prf` wrap（`PUT /me/e2ee/keyring`，新增不需要近期驗證）。
  - `GET /me/e2ee` 的 `transition`（進行中的暫存轉換摘要，[e2ee.md](e2ee.md) §10.1）不是 `null` 時，帳號頁的 E2EE 區塊顯示「另一台裝置（名稱）正在切換加密設定」（`own = true` 時為「正在切換加密設定」），並提供**中止**（`DELETE /me/e2ee/transitions/{id}`，任何裝置都能中止、不需近期驗證、不遺失資料，[e2ee.md](e2ee.md) §10.3.7）。網頁不發起、不上傳、不提交轉換；同步照常進行，提交後依 `410` 的 epoch 規則鎖定。
  - **信任限制**：網頁解鎖與 PRF 交接使用的都是伺服器提供的 JavaScript，惡意伺服器可以在解鎖的那一刻竊取輸入的金鑰或 PRF 輸出（ADR-0015 §3）。介面明示這一點。
- **CSP**：`script-src 'self' 'wasm-unsafe-eval'`，libsodium 的 WebAssembly 需要它（不開放 `eval()`）。libsodium 以延遲載入的獨立 chunk 發出（約 530 KB），只有進入解鎖流程才下載。
