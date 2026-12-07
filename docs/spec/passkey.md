# Passkey（WebAuthn）與只用 Passkey 的帳號

設計背景：App 專案的 ADR-0015 §4.2、§6.1–6.5（K1 + K5）。本文件描述伺服器行為，包含 App 的瀏覽器交接（第 10 節，K2 伺服器端）與 PRF 的傳遞（K4）。端點細節見 `api/openapi.yaml`。

## 1. Relying Party

- 函式庫：`github.com/go-webauthn/webauthn`（需要 Go 1.26，`go.mod` 與 `Dockerfile` 已跟進）。
- **RP ID** 是 `SHINSOU_PUBLIC_URL` 的主機名稱（不含連接埠），**origin** 是該 URL 的 scheme + 主機 + 連接埠。必須是 `https`；`http` 只接受 `localhost`（開發用）。`SHINSOU_PUBLIC_URL` 未設定或不合規時 Passkey 功能不可用（`features.passkeys = false`，端點回 `403 feature_disabled`），啟動時記錄警告。
- 固定參數：`userVerification = required`、`residentKey = required`、`attestation = none`、演算法用函式庫預設（ES256、RS256、EdDSA）。用戶端回傳未請求的擴充輸出（例如登入時的 `prf` 結果）時忽略，不拒絕。
- **`user.id`**：`users.webauthn_user_handle`，隨機 64 bytes，第一次需要時才建立（既有帳號沒有）。
- **RP ID 變更偵測**：第一次啟動時把 RP ID 存進 `instance_settings.webauthn_rp_id`。之後啟動發現與目前不同：
  - 沒有任何 Passkey：直接更新儲存值。
  - 已有 Passkey：記錄警告（既有 Passkey 全部失效，只用 Passkey 的帳號要走復原流程），`GET /api/v1/admin/overview` 的 `passkeys.rpIdChanged = true`，並列出 `rpId`、`storedRpId`、`credentials`、`passkeyOnlyUsers`。管理員確認後呼叫 `POST /api/v1/admin/passkeys/rp-id/accept`（寫入稽核 `passkey.rp_id_accept`）才會更新儲存值。
- **Android 原生**：`SHINSOU_ANDROID_APP_FINGERPRINTS` 有值時，(a) 提供 `GET /.well-known/assetlinks.json`（package `dev.shinsou.kmp`），(b) 信任 `android:apk-key-hash:<base64url(SHA-256)>` 這種 origin。空值（預設）時 `assetlinks.json` 回 404。官方簽章指紋尚未填入（程式內 `defaultAndroidFingerprints` 為空，TODO）。

## 2. 實例設定

| 設定 | 環境變數 | 預設 | 說明 |
|---|---|---|---|
| `passkeys` | `SHINSOU_PASSKEYS` | `enabled` | `disabled` 時不能用 Passkey 登入、註冊、新增；已登錄的 Passkey 仍可列出、改名、刪除 |
| `passwordless` | `SHINSOU_PASSWORDLESS` | `enabled` | 是否允許只用 Passkey 註冊與移除密碼 |

兩者都可在管理後台（`PATCH /api/v1/admin/settings`）修改。**保護**：存在只用 Passkey 的帳號（沒有密碼）時，把 `passkeys` 改成 `disabled` 回 `409 passkey_only_users_exist`（錯誤內容附 `count`），避免這些帳號被鎖在外面。管理員確認後可在同一個 PATCH 加上 `"force": true` 強制執行；稽核紀錄 `settings.update` 的 `detail.changes.passkeysForced` 會記下受影響的帳號數。管理員也可以先用 `passkeyOnlyUsers` 評估，再發 recovery link。

`GET /.well-known/shinsou`：`features.passkeys`（設定開啟且 RP 可用）、`features.passwordless`（還要 `passwordless` 開啟）、`authMethods`（`["password"]`，Passkey 可用時為 `["password", "passkey"]`）。

## 3. 儀式（ceremony）

所有 options 端點回 `{ ceremonyId, publicKey }`，`publicKey` 是 WebAuthn 的 `PublicKeyCredentialCreationOptions` 或 `PublicKeyCredentialRequestOptions`（JSON，可直接交給 `PublicKeyCredential.parse…FromJSON` 或 `@simplewebauthn/browser`）。對應的 verify 端點送 `{ ceremonyId, credential, … }`，`credential` 是瀏覽器序列化後的 `PublicKeyCredential`（`toJSON()`）。

- 挑戰與 session 存在 `webauthn_ceremonies`（5 分鐘到期，`jobs` 清理）。**每個儀式只能用一次**：不論 verify 成功與否都會刪除，所以挑戰不會被重送。`kind` 為 `register`、`login`、`reauth`、`signup`，且 `register`／`reauth` 綁定使用者。`register`／`reauth` 另外綁定**建立它的登入工作階段（`session_id`，見第 11 節）**，`reauth` 還綁定**用途（`intent`）**：finish 時任何一項不符，一律回「儀式不存在」的 `400 bad_request`，而且**不會消耗**該儀式（別的裝置不能用搶先完成或故意送錯來燒掉擁有者的儀式）。同帳號的其他裝置因此無法用別人的 `ceremonyId` 取得近期驗證。
- 驗證失敗：註冊類回 `400 passkey_invalid`（訊息帶函式庫的原因），登入與近期驗證類回 `401 passkey_invalid`（訊息不帶細節）。儀式不存在、過期或已用過回 `400 bad_request`。

## 4. 端點

### 4.1 管理自己的 Passkey（需 Bearer 權杖）

| 端點 | 說明 |
|---|---|
| `POST /api/v1/me/passkeys/register/options`、`…/verify` | 新增 Passkey，**需要近期驗證**。options 帶 `excludeCredentials`（避免重複）與 `extensions.prf`（只偵測支援，不帶 salt），`credProps` 也會請求。verify 記錄 `prf_capable`（`clientExtensionResults.prf.enabled`）、備份旗標、傳輸方式、AAGUID。`name` 可省略（預設 `Passkey N`），最多 64 字元。每個帳號最多 20 把 |
| `GET /api/v1/me/passkeys` | 列出（`id`、`credentialId`、`name`、`createdAt`、`lastUsedAt`、`prfCapable`、`backupEligible`、`backupState`、`transports`、`aaguid`） |
| `PATCH /api/v1/me/passkeys/{passkeyId}` | 改名 |
| `DELETE /api/v1/me/passkeys/{passkeyId}` | 刪除，**需要近期驗證**。沒有密碼且這是最後一把 → `409 last_login_method`。交易內呼叫 `SetPasskeyRemovedHook`（見 §8） |

### 4.2 登入

| 端點 | 說明 |
|---|---|
| `POST /api/v1/web/passkey/options`、`…/verify` | 網頁登入：可探索憑證（不需使用者名稱），支援 conditional UI（由前端決定 mediation）。先 `checkOrigin`，成功後走 `webSessionResponse`（建立網頁工作階段與它的 cookie，以及 `shinsou_device`；見 `web.md` §1） |
| `POST /api/v1/auth/passkey/options`、`…/verify` | App 登入：回 `Session`（權杖 + 裝置）。verify 帶 `device`（同 `POST /auth/login`） |

兩者都套用與密碼登入相同的 IP 限流（`SHINSOU_AUTH_RATE_*`）。檢查項目：停權帳號 → `403 forbidden`；**簽章計數器**必須比儲存值大，否則視為複製的認證器，回 `401 passkey_invalid` 並寫入稽核 `passkey.counter_regression`（儲存值不變）；儲存值與回報值**都是 0**（同步型 Passkey）時放行。計數器以條件式 `update` 寫入，兩個並行的斷言不會同時成功。成功時更新計數器、`backup_state`、`last_used_at`。

### 4.3 只用 Passkey 的註冊（`passwordless` 開啟時）

| 端點 | 說明 |
|---|---|
| `POST /api/v1/web/register/passkey/options`、`…/verify` | 網頁（cookie） |
| `POST /api/v1/auth/register/passkey/options`、`…/verify` | App（`Session`，201） |

options 收 `{ username, email?, inviteCode?, setupCode? }`，套用與密碼註冊相同的規則：註冊政策（`closed` → `403 registration_closed`；`invite` 要有效的邀請碼 → `403 invite_required`）、第一位管理員的 `setupCode`、帳號名稱 `^[a-z0-9_]{3,32}$`、`emailVerification=required` 時要有 email、帳號名稱與 email 不得重複（`409 username_taken`／`email_taken`）。**verify（finish）階段會用目前的實例政策重新檢查**：開始後管理員把註冊改成 `closed`（`403 registration_closed`）、把 `emailVerification` 改成 `required` 而儀式內沒有 email（`422 email_required`）、或把 `passwordless`／`passkeys` 關閉（`403 feature_disabled`），都不會建立帳號。options 階段**只檢查、不消耗**邀請碼與 setup code（避免認證器已建立 Passkey 才發現邀請碼錯）；verify 要重送 `inviteCode`／`setupCode`，在建立帳號的交易內才真正消耗。使用者名稱、email 與預先產生的 user handle 存在儀式 session，verify 時不能更改。

帳號建立後 `password_hash` 為空，並寫入稽核 `passkey.register`（`detail.signup = true`）。

### 4.4 近期驗證（reauth）

- `POST /api/v1/auth/reauth`、`POST /api/v1/web/reauth`（後者先 `checkOrigin`）：Bearer 權杖，body 為 `{ password }` **或** `{ ceremonyId, credential }`。成功回 `204`，把**目前裝置**的 `devices.reauth_at` 設為現在，5 分鐘內有效（`ReauthWindow`）。
- `POST /api/v1/auth/reauth/options`、`POST /api/v1/web/reauth/options`：回該帳號所有 Passkey 的 allow list 斷言選項（沒有 Passkey → `409 conflict`）。請求內容選填 `{ "intent": "reauth" | "app_auth" }`，預設 `reauth`（空內容相容舊用戶端），其他值 `422 validation_failed`。儀式綁定呼叫它的工作階段與這個 intent：`reauth` 只能在 `POST …/reauth` 完成，`app_auth` 只能在 `POST /api/v1/web/app-auth/complete` 完成（`/app-auth` 頁面送 `app_auth`）；PRF 解鎖與新增 PRF wrap 只用到斷言結果，不會 finish 儀式。
- 只用 Passkey 的帳號沒有密碼，`{ password }` 一律是 `401 invalid_credentials`，只能用 Passkey。
- App 也可經瀏覽器交接的 `intent=reauth`（見第 10 節）以網頁上的 Passkey 斷言確認帳號，結果是把 App 裝置（Bearer 所屬裝置）的 `reauth_at` 設為現在。
- **登入本身也算一次驗證**：任何新的工作階段（密碼、Passkey、註冊）都會把新裝置的 `reauth_at` 設為現在；更新權杖（refresh）不會延長。
- 需要近期驗證的操作，不符合時回 `403 reauth_required`：
  - 新增 Passkey（options 與 verify）、刪除 Passkey；
  - `DELETE /api/v1/me/password`；
  - `PUT /api/v1/me/password` 在帳號**沒有密碼**時（取代 `currentPassword`）；
  - `PUT /api/v1/me/email` 與 `POST /api/v1/me/delete` 在帳號**沒有密碼**時（有密碼的帳號仍然比對密碼，行為不變）。

### 4.5 密碼

- `PUT /api/v1/me/password`（`POST` 保留為同義）：有密碼 → 需要 `currentPassword`；沒有密碼 → 需要近期驗證，`currentPassword` 可省略。兩者都登出其他裝置。稽核 `password.change`／`password.set`；設定密碼時寄通知。
- `DELETE /api/v1/me/password`：改為只用 Passkey。需要 `passwordless` 與 `passkeys` 開啟、近期驗證、至少一把 Passkey（否則 `409 last_login_method`）；帳號本來就沒有密碼 → `409 conflict`。稽核 `password.remove`、寄通知。不登出其他裝置。
- 密碼登入遇到沒有密碼的帳號，等同密碼錯誤：同樣執行 `DummyVerify`，回 `401 invalid_credentials`，無法由回應或耗時區分。

### 4.6 「至少一種登入方式」

先 `SELECT … FROM users WHERE id = $1 FOR UPDATE` 鎖定 `users` 列，**再用另一句查詢**計算 Passkey 數量（READ COMMITTED 下，若鎖定與計數在同一句，計數用的是取得鎖之前的快照，兩個各刪一種方式的交易會各自看到另一種還在）。刪除密碼、刪除 Passkey、新增 Passkey 都走同一個流程（`lockLoginMethods`），所以彼此串行化。在交易內鎖定後檢查（刪除密碼另外先取得第 12 節的 passkey advisory lock）：刪除最後一把 Passkey（且沒有密碼）與移除密碼（且沒有 Passkey）都回 `409 last_login_method`。資料表沒有 check constraint，規則完全由服務層保證。

## 5. 忘記密碼（email）

沿用既有的 `POST /api/v1/auth/password/forgot|reset` 與 email 權杖（1 小時、單次）。只用 Passkey 的帳號只要有可寄信的 email 也會收到連結，開啟後設定的密碼讓帳號變成「密碼 + Passkey」（信件文案與一般重設相同）。重設會登出所有裝置、**不刪除 Passkey**、寫入稽核 `password.reset` 並寄通知。

## 6. 管理員復原連結

- `POST /api/v1/admin/users/{userId}/recovery-link`（管理員）與命令列 `shinsou-server admin recovery-link <username>`：產生一次性權杖（`shrec_` + 32 bytes base64url，資料庫只存 SHA-256），**24 小時**有效，回傳 `{ token, url, expiresAt }`，`url` 為 `<PUBLIC_URL>/recover#token=…`（權杖放在 fragment，不進 log；前端頁面 `/recover` 讓使用者設定新密碼，管理後台的使用者列表有「建立復原連結」按鈕）。同一使用者新的連結會作廢舊的未使用連結。稽核 `recovery.create`。命令列發出時 `created_by` 為空。
- `POST /api/v1/auth/recovery/redeem`（未登入、套用 IP 限流）：`{ token, newPassword }`。成功回 `204`：設定密碼、**登出該帳號所有裝置**、權杖用完即失效；Passkey 保留（登入後再新增 Passkey）。無效、過期、已用過一律 `400 invalid_token`。稽核 `recovery.redeem`、寄通知。

## 7. 通知信與稽核

有 SMTP 且帳號有 email（email 已驗證，或實例不要求驗證）時，下列事件會寄「帳號安全通知」：`passkey_added`、`passkey_removed`、`password_set`、`password_removed`、`password_reset`、`recovery_redeemed`。

稽核 action：`passkey.register`、`passkey.remove`、`passkey.counter_regression`、`passkey.rp_id_accept`、`password.set`、`password.change`、`password.remove`、`password.reset`、`recovery.create`、`recovery.redeem`。`detail` 不含權杖、密碼或 credential 內容（`passkey.counter_regression` 只含 credentialId）。

## 8. 與 E2EE 的接點

- `auth.Service.SetPasskeyRemovedHook`：刪除 Passkey 的交易內呼叫。`httpapi.New` 裝上 `e2eesvc.PasskeyRemoved`，在同一個交易內從 keyring 移除對應的 `prf` wrap（`id = b64u(credentialId)`）並把 keyring 版本加一，稽核 action 為 `e2ee.prf_wrap_removed`。
- `webauthn_credentials.prf_capable` 已記錄；PRF salt（`e2ee.md` §7）只在 `evaluate` 階段才需要，註冊時不帶。
- `app_auth_codes`（含 `sealed_prf`、`credential_id`）供瀏覽器交接使用，見第 10 節。

## 9. 資料表

見 `migrations/00006_passkeys.sql` 與 `00008_app_auth_codes.sql`（`00010_app_auth_source_device.sql` 加 `app_auth_codes.source_device_id`；`00011_ceremony_binding.sql` 加 `webauthn_ceremonies.session_id`、`intent`；`00012_device_sessions.sql` 加 `devices.session_id`；`00006`／`00007` 的 down 在有純 Passkey 帳號或已加密帳號時 `RAISE EXCEPTION` 拒絕降版）（`app_auth_codes.credential_id`、intent 的 check constraint；`00009_app_auth_reauth_intent.sql` 加入 `reauth`）：`users.webauthn_user_handle`（可為空、唯一）、`users.password_hash` 改為可為空、`devices.reauth_at`、`webauthn_credentials`、`webauthn_ceremonies`、`app_auth_codes`、`account_recovery_tokens`。與 ADR §6.2 的差異：`account_recovery_tokens.created_by` 可為空（命令列發出）並多一個 `created_at`；沒有 `users_has_login_method` check constraint（由服務層保證）；`webauthn_ceremonies.kind` 有 check constraint。`jobs` 每輪清理過期的儀式，以及過期超過 7 天的 `app_auth_codes` 與復原權杖。

`User`（`/me`、登入回應）多了 `hasPassword` 與 `passkeyCount`，前端據此決定要顯示「目前的密碼」還是「用 Passkey 確認」。


## 10. App 的瀏覽器交接與 PRF 傳遞（K2 伺服器端、K4）

流程：App 產生 PKCE `code_verifier` 與一次性 X25519 金鑰對，開啟 `GET /app-auth?...`（SPA 路由，不需要伺服器端程式）；頁面讓使用者驗證，呼叫 `POST /api/v1/web/app-auth/complete` 取得 `redirectUrl` 並導向它；App 在 `redirect_uri` 收到 `code`，再用 `POST /api/v1/auth/app/token` 兌換。`/.well-known/shinsou` 的 `appAuth` 回 `{ authorizePath: "/app-auth", tokenPath: "/api/v1/auth/app/token" }`。

### 10.1 `/app-auth` 查詢參數

| 參數 | 說明 |
|---|---|
| `client` | 固定為 `shinsou-app`，其他值頁面拒絕 |
| `intent` | `login`、`register`、`enroll`（在網頁新增一把 Passkey）、`prf`（為已解鎖的 App 取得 PRF 金鑰）、`reauth`（以 Passkey 斷言確認帳號，不需 `epk`、沒有 PRF） |
| `redirect_uri` | 只接受 `shinsou://auth/callback` 與 `http://127.0.0.1:<port>/callback`（埠號 1024–65535，沒有 query、fragment、使用者資訊）。伺服器（`auth.ValidRedirectURI`）與頁面都檢查，其他形式一律拒絕 |
| `code_challenge` | `base64url(SHA-256(code_verifier))`，43 字元（只支援 S256） |
| `state` | 1–256 個 `A-Za-z0-9._~-` 字元，原樣附在導回網址 |
| `device` | b64u(JSON) `{ name, platform, appVersion }`，`platform` 為 `android`、`ios`、`desktop`（不可為 `web`）；頁面把「哪個 App／裝置」顯示給使用者 |
| `epk` | 選填，App 的 X25519 公鑰（b64u、32 bytes）。`intent=prf` 必填；`login` 帶了才會處理 PRF |

### 10.2 `POST /api/v1/web/app-auth/complete`

需要網頁工作階段（Bearer，經 `checkOrigin`、IP 限流）。請求：`{ intent, redirectUri, codeChallenge, state, device, sealedPrf?, ceremonyId?, credential? }`。

- **必須是剛在頁面中驗證過**：工作階段要在 5 分鐘內確認過（`devices.reauth_at`，見 4.4）。在頁面登入或註冊本身就算；頁面開啟時若是沿用舊的 cookie 工作階段，會得到 `403 reauth_required`，頁面要求使用者用密碼或 Passkey 確認後再試，所以使用者永遠會看到「要把這個帳號交給哪個裝置」並主動確認。
- **`enroll`、`prf`、`reauth` 與任何帶 `sealedPrf` 的請求**必須帶 Passkey 斷言（`ceremonyId` + `credential`，選項來自 `POST /api/v1/web/reauth/options`）；伺服器驗證斷言（同一儀式只能用一次、計數器規則同登入），並以簽章的 credential 作為回傳給 App 的 `credentialId`。`prf` 另外必須有 `sealedPrf`（`enroll` 的認證器若不支援 PRF 則可以沒有）。`reauth` 不得帶 `sealedPrf`（回 `422 validation_failed`），也不需要 `epk`；斷言驗證通過本身就是確認。沒有斷言回 `422 validation_failed`。有斷言時不再要求 5 分鐘內確認（斷言本身就是確認）。
- `sealedPrf` 是 b64u，解碼後 64–4096 bytes，內容為 `crypto_box_seal("shx-prf/v1|" + b64u(credentialId) + "|" + b64u(K_prf), epk)`（見 `e2ee.md` §7）。**伺服器只儲存它、無法解開，也不驗證內容**；PRF 輸出與 `K_prf` 永遠不會離開瀏覽器。
- 成功時寫入 `app_auth_codes`（授權碼 32 bytes 隨機，只存 SHA-256；60 秒有效）與稽核 `app_auth.issue`（`detail` 有 intent、裝置名稱、平台、是否帶 PRF，沒有授權碼），回 `200 { "redirectUrl": "<redirectUri>?code=…&state=…" }`。

### 10.3 `POST /api/v1/auth/app/token`

請求 `{ code, code_verifier, redirect_uri, installationSecret? }`（snake_case，與 OAuth 一致；`installationSecret` 選填：省略與 `null` 相同，字串必須是 43 字元 base64url，其他型別與格式錯誤回 `422`，且在使用授權碼之前檢查，不燒掉授權碼；見 §15），套用登入的 IP 限流，Bearer 選填。授權碼只保存 `installationId`，認領由這裡的密鑰決定。

- 授權碼**只能用一次**：先鎖定該列並標記為已用，才檢查其他條件，所以 `code_verifier` 或 `redirect_uri` 不符會**燒掉**授權碼，重送也一樣失敗。PKCE 以 S256 重算並以固定時間比較；`redirect_uri` 必須與簽發時逐字相同。授權碼不存在、過期、已用、驗證器格式不符或比對失敗，一律 `400 invalid_grant`（不區分原因）。
- `intent` 為 `login`、`register`：用簽發時儲存的 `device` 建立裝置與工作階段（`newSession`），回應與 `POST /auth/login` 相同（含 `user.encryption`、`epoch`），加上 `intent`，以及有值時的 `sealedPrf`、`credentialId`。帳號被停權回 `403 forbidden`。
- `intent` 為 `enroll`、`prf`：必須帶**同一個帳號**的 Bearer 權杖。沒有權杖回 `401 unauthorized`（授權碼保持未使用）；權杖屬於別的帳號回 `400 invalid_grant`（授權碼已燒掉）。**不建立工作階段**，只回 `{ intent, sealedPrf, credentialId }`。
- `intent` 為 `reauth`：同樣必須帶**同一個帳號**的 Bearer 權杖（沒有權杖 `401`、授權碼保持未使用；別的帳號 `400 invalid_grant`、授權碼已燒掉）。**不建立工作階段**，把該 Bearer 權杖所屬 App 裝置的 `devices.reauth_at` 設為現在，回 `200 { "intent": "reauth", "ok": true }`（簽發時有 `credentialId` 則一併回傳）。
- App 取得 `sealedPrf` 後以私鑰解開，必須確認前綴與 `credentialId`，再用 `check` 驗證 AMK（見 ADR §6.5）；任一步失敗當作這把 Passkey 沒有可用的 wrap。
- 授權碼記錄簽發它的**來源工作階段**（`app_auth_codes.source_device_id` 與 `source_session_id`，`00010`；session 見第 11 節）。兌換時在同一個交易內確認來源裝置存在、未撤銷，**而且它目前的 `session_id` 等於簽發時記錄的**，否則 `400 invalid_grant`：登出、被撤銷、或同一裝置（瀏覽器）重新登入後，前一次登入簽發的授權碼都不能再兌換。改密碼（其他裝置）、忘記密碼／管理員復原／停權（撤銷全部裝置）與同一裝置重新登入時，也會一併刪除尚未兌換的授權碼；單一裝置登出不鎖授權碼，靠兌換時的檢查（授權碼 60 秒到期）。
- **鎖定順序固定為 `users → app_auth_codes → devices`**：`RevokeUserDevices`（管理員登出使用者／刪除使用者、重設密碼、復原連結）先鎖使用者列，再刪授權碼，再撤銷裝置；兌換先無鎖查出授權碼的 `user_id`，對使用者列取排他鎖（`FOR UPDATE`，與 §13 及程式一致），再鎖授權碼並重新讀取驗證，最後才建立 App 的裝置。舊的順序（兌換先鎖授權碼、建立裝置時才需要使用者列）會和上述流程互相死鎖。
- 過期超過 7 天的授權碼由 `jobs` 清除（見第 9 節）。

### 10.4 PRF 的兩步驟設計（選定的做法）

PRF 的 salt 依使用者的 user handle 計算（`e2ee.md` §7），而可探索憑證的登入（`/web/passkey/options`）在選憑證之前不知道是誰，無法在 `prf.eval` 帶上 salt，`evalByCredential` 也要事先知道 credential。因此：

1. **第一步：登入。** 頁面照一般流程用可探索憑證登入（`/web/passkey/options`、`/verify`）。這一步不帶 PRF，伺服器照常忽略任何未請求的擴充輸出。
2. **第二步：確認 + PRF。** 此時身分已知。頁面呼叫 `POST /api/v1/web/reauth/options`，伺服器**一律**在選項帶上 `extensions.prf.eval.first = SHA-256("shinsou-e2ee-prf-v1|" + b64u(userHandle))`，頁面再做一次斷言（`allowCredentials` 縮到該帳號 keyring 裡有 `prf` wrap 的 Passkey，沒有 keyring 時縮到 `prfCapable` 的 Passkey）。從 `clientExtensionResults.prf.results.first` 取出 PRF 輸出，在瀏覽器內算 `K_prf = subkey(prfOutput, "prf", 1)`，封給 `epk`，把 `sealedPrf` 與這次斷言一起送到 `/web/app-auth/complete`。

代價是使用者要觸碰兩次認證器（登入、PRF）。只有符合下列條件才執行第二步：`intent` 是 `prf`／`enroll`，或 `intent=login` 且 App 帶了 `epk`、帳號已加密、keyring 有 `prf` wrap 且該 Passkey 在帳號名下。其餘情況（沒有 `epk`、帳號未加密、沒有 prf wrap、認證器沒有回 PRF 結果）完全略過 PRF，登入照常完成，App 停在 Locked。

`POST /me/passkeys/register/options` 仍只帶不含 salt 的 `prf`（偵測支援，見 4.1）；`/me/passkeys/…` 與 `/auth/reauth/options`、`/web/reauth/options` 的差別只在 reauth 選項多了 `prf.eval`。

### 10.5 網頁信任限制

交接頁與網頁解鎖都是伺服器提供的 JavaScript，惡意伺服器可以在 PRF 解鎖那一刻把 PRF 輸出傳出去（ADR §3）。頁面在 `prf` 流程與「在此瀏覽器解鎖」處明示這一點；復原金鑰、密語與裝置轉移請在 App 內進行，Android 原生 Credential Manager 路徑不經過網頁。CSP 因此加上 `script-src 'self' 'wasm-unsafe-eval'`（libsodium 的 WebAssembly，不開放 `eval()`）。

## 11. 登入工作階段（session）

同一裝置重新登入原本只是沿用裝置 UUID（瀏覽器的 device cookie 對應一個裝置），舊的 access token、交接碼、passkey 儀式與近期驗證因此仍屬於「同一個裝置」，前一次登入的東西可以被新登入完成。引入獨立的 session id（`00012_device_sessions.sql`，`devices.session_id uuid`，預設 `gen_random_uuid()`）：

- **同一裝置重新登入**（`claimDevice`）產生新的 `session_id`、刪除舊的 refresh token 與該裝置尚未兌換的交接碼；裝置 UUID 與 `sync_device_id`（同步識別）不變。refresh 不改變 `session_id`。
- **每個 access token 都帶唯一的 `jti`**（隨機 UUID）：同一秒、同一裝置、同一 session 重新簽發的 access token（例如寬限期內的重試、同一安裝的重複登入）也一定是不同的字串，用戶端與測試可以靠它區分每次簽發。
- **access token 帶 `sid` claim**，驗證時必須等於裝置目前的 `session_id`；重新登入使舊的 access token 立即失效（`401`）。沒有 `sid` 的舊 token 一律無效（升級後用 refresh token 換新）。
- **登入回應與 refresh 回應都帶 `"userId"` 與 `"sessionId"`**（`Session`、`WebSession`、`POST /web/refresh` 的 `{ accessToken, accessTokenExpiresAt, userId, sessionId }`）。用戶端用它們核對：refresh 讀到的 cookie 可能已被另一個分頁換成別的帳號或新的登入，兩者任一與本分頁記住的不同就是身分改變，不可再以新 token 重送原請求（見 `web.md`）。
- **綁定 session 的東西**：交接碼（`source_session_id`）、`register`／`reauth` 儀式（`webauthn_ceremonies.session_id`）、近期驗證（`devices.reauth_at` 在新登入時重設為現在；舊 session 的 access token 已失效，所以它的確認不會延續到新 session）。

## 12. 「誰還能登入」的 advisory lock

`pg_advisory_xact_lock(settings.PasskeyLockKey)`（固定 key，交易層級）串行化三件事：

1. `PATCH /admin/settings` 關閉 `passkeys`：計算沒有密碼的帳號數（`409 passkey_only_users_exist`）與寫入設定在**同一個交易**內，先取得鎖；
2. 只用 Passkey 的註冊 finish（建立無密碼帳號）；
3. `DELETE /me/password`（改成只用 Passkey）。

2、3 取得鎖之後，**從資料庫（不是記憶體快取）讀取有效政策**（`settings.Store.Fresh`），`passkeys` 或 `passwordless` 已關閉就回 `403 feature_disabled`。因此關閉 passkeys 與純 Passkey 註冊／移除密碼不會交錯：不是設定先提交（之後的註冊與移除被拒），就是帳號先提交（設定看到它，要求 `force`）。

## 13. 建立 session 的交易（鎖序與重新檢查）

所有建立 session 的路徑（密碼登入、passkey 登入、App 交接碼兌換、註冊）共用同一個順序：**`users`（`FOR UPDATE`）→ credential／交接碼 → `devices`**。

- 建立 session 的第一步是 `lockForSession`：鎖使用者列，重新讀取狀態（已刪除 → `401`；停權 → `403`），並確認驗證時依賴的條件仍成立：密碼登入要求目前的 `password_hash` 仍等於驗證時用的雜湊（改密碼、移除密碼後回 `401 invalid_credentials`）；passkey 登入要求該 credential 仍存在（`401 passkey_invalid`）。交易外的驗證只是快速路徑。
- passkey 登入先鎖使用者、再更新 credential 的簽章計數、再建立裝置（舊順序是先更新 credential，建裝置時才因 FK 需要使用者列，會和刪除 passkey／全裝置撤銷死鎖）。App 交接碼兌換同樣改為先 `FOR UPDATE` 使用者列（不用 `FOR SHARE`，避免兩次兌換互相升級鎖而死鎖）；`claimDevice` 刪交接碼時，使用者列已被鎖住。
- Email 連結與復原連結不建立 session（只撤銷全部裝置），沿用 `RevokeUserDevices` 的 `users → 交接碼 → devices` 順序。
- 帳號建立（註冊）在 advisory lock 之下一次讀取並驗證所有建帳政策（`registration`、`emailVerification`、`passkeys`、`passwordless`、邀請碼／setup code），再消耗邀請碼與寫入使用者。
- 串流（WebSocket、SSE）的定期檢查比對 access token 的 `sid`：session 被取代（同一裝置重新登入）或撤銷就關閉連線。`reauth_at` 的更新是一個條件式 `UPDATE`（使用者啟用、裝置屬於該使用者、`session_id` 相同、未撤銷），沒有更新到任何列回 `401`。

## 14. 敏感寫入的呼叫者重新檢查（`LockCaller`）

需要近期驗證、或會新增／移除登入方式、清資料、改金鑰的寫入，middleware 在交易前讀到的 `ReauthAt`、session 與帳號狀態，在等鎖期間可能已失效（登出、撤銷、被重新登入取代、確認過期）。這些寫入的交易一律先呼叫 `auth.LockCaller`：依鎖序先 `FOR UPDATE` 使用者列、再 `FOR SHARE` 呼叫裝置列，在鎖內重讀並檢查：使用者 `status = active`、裝置未撤銷、`devices.session_id` 等於呼叫者 token 的 `sid`（否則 `401`），以及（需要時）`reauth_at` 仍在 5 分鐘窗口內（否則 `403 reauth_required`）。密碼相關的寫入另外比對驗證時讀到的 `password_hash`（不符 `409 conflict`／`401 invalid_credentials`）。

套用的端點：Passkey 新增（verify）、改名、刪除；密碼設定、變更、移除；`PUT /me/email`；`POST /me/delete`；`PUT /me/e2ee/keyring`（需要近期驗證的移除／改動 wrap）；加密轉換：開始、提交、中止與重設（`LockCaller(false)`；開始與重設在鎖內以 `RequireFreshReauth` 檢查近期驗證，且**同內容的重送先於它判斷**，提交與中止不需要重新驗證）。上傳暫存記錄**不鎖 `users`**：先對呼叫者的裝置列取 `FOR SHARE`（`LockCallerDevice`，確認 session 與帳號狀態），再鎖轉換列；讀取來源在 `REPEATABLE READ` 唯讀交易內檢查 session（鎖序見 [e2ee.md](e2ee.md) §10.3.10）；`POST /me/e2ee/handoffs`（建立）與 `…/deliver`。刪除 Passkey 的交易同時刪除該 credential 簽發的未兌換交接碼；兌換時也在使用者鎖下重查 `credential_id` 仍存在。

復原連結簽發與管理員更新使用者共用管理員 advisory lock（`LockActiveAdmins`），先鎖所有啟用中管理員，再依 UUID 順序同時鎖 actor 與 target，避免互相死鎖。

## 15. App 的穩定安裝身分（`installationId` 與 `installationSecret`）

App 在第一次啟動時產生兩個值並存在安全儲存裡（登出不清除、只產生一次）：`installationId`（UUID）與 `installationSecret`（32 bytes 亂數，base64url **不補等號**，**剛好 43 個字元**）。

**哪些請求帶什麼**

- 原生 API：`POST /auth/login`、`/auth/register`、`/auth/passkey/verify`、`/auth/register/passkey/verify` 的 `device` 物件帶 `installationId` 與 `installationSecret`。
- **瀏覽器交接**（App Passkey 登入）：**密鑰不放在網址**。App 開啟 `/app-auth` 時，`device` 查詢參數（base64url JSON）只帶 `name`、`platform`、`appVersion` 與 `installationId` 這些非機密欄位。頁面解析並驗證 `installationId`（UUID，轉小寫），再由 `POST /web/app-auth/complete` 的 `device` 送給伺服器。**密鑰在兌換時才送**：`POST /auth/app/token` 的 body 多一個選填欄位 `installationSecret`（格式同上）。
  - 前端的規則（**採「拒絕」而不是「忽略」**）：`device` 參數裡只要有 `installationSecret` 這個成員（不論值是什麼），頁面視為 `device` 參數錯誤、不送出。**在 Vue Router 初始化之前**（`main.ts` 最先匯入的 `lib/handoffCapture`）就擷取 `/app-auth` 網址上的 `device` 參數並用 `history.replaceState` 清掉，解析結果只保留在記憶體：路由的第一個位置、之後的每個 `route.fullPath`、登入轉址的 `redirect`、歷史紀錄與複製的連結都不再帶它；登入後回到交接頁，頁面從記憶體讀取。重新整理頁面會遺失它（App 重新開啟頁面即可）。
  - 伺服器的規則：`/web/app-auth/complete` 用專用的 `device` 結構（只有 `name`、`platform`、`appVersion`、`installationId`），**完全不讀** `installationSecret`：任何型別（字串、數字、`null`、物件……）都不報錯、不驗證、不保存，也不影響認領。授權碼只保存 `installationId`。
  - 兌換時：伺服器用授權碼裡的 `installationId` 與 body 的 `installationSecret` 判斷認領；body 沒有密鑰（欄位不存在）視為新安裝，一律建新裝置。

**格式與錯誤碼**（原生 API 與瀏覽器相同；瀏覽器端的頁面在送出前也用同樣規則檢查）

- `installationId` 不是 UUID，或是空字串：`400 bad_request`。
- `installationSecret` 有給但格式不對 → `422 validation_failed`：**先檢查長度剛好 43 個字元，再做嚴格的 base64url 解碼**（不補 `=`、不接受標準字母表、尾端位元必須是零），解碼後必須剛好 32 bytes。**空字串是格式錯誤**（422），與「欄位不存在」不同。兌換請求的格式錯誤在使用授權碼之前就回 422，不會燒掉授權碼。
- `installationId` 有給、`installationSecret` **不存在**：不是錯誤，視同新安裝（建新裝置）。
- 沒有 `installationId`（密鑰單獨出現時仍檢查格式，但會被忽略）：維持舊行為，每次登入建立新裝置（舊 App 相容）。

**認領規則**：以 `(user_id, installation_id, installation_secret_hash)` 三者共同定位一列（部分唯一索引也是這三者），找到後仍以**常數時間**比對雜湊，而且該列沒有被使用者登出或刪除（`revoked_at` 為空），才沿用：同一個裝置 `id` 與 `syncDeviceId`，換新的 `session_id`、刪除它的 refresh token 與未兌換的交接碼，舊 session 的 access token 立即失效（與 §11 的 `sid` 比對一致）；該裝置名下的暫存轉換（E2EE）因此在重新登入後仍屬於這個裝置，可以繼續上傳與提交。

- **找不到（`installationId` 不認得，或密鑰不符）一律建立新裝置**，並記下這次的 `(installation_id, 雜湊)`。因為查詢是三者並用，**不同密鑰互不干擾**：它們是不同的列，沒有任何列被鎖定、讀取或修改，所以回應、做的工作與時序都不取決於「這個 ID 是否已被使用」，無法透過登入行為探測。同一個密鑰再次登入會認領它上次建出的那一列。
- 沒帶密鑰、既有列沒有雜湊（舊資料）：新裝置，不記錄安裝身分。
- **使用者刪除（登出）的裝置不會被認領**：`DELETE /devices/{id}` 與登出都是標記撤銷（`revoked_at`）。下次以相同的 `installationId` 與密鑰登入時，撤銷的列被取代為一個**新的**裝置（新 `id`，新 session），不會被復活，所以刪除一定有效。被取代的列連同它的暫存轉換一起刪除。
- **撤銷裝置同時中止它的暫存轉換**：`DELETE /devices/{id}`、登出、以及撤銷全部裝置（改密碼、管理員登出使用者等）在**同一個交易**內，把該裝置名下 `staging` 的 E2EE 轉換改為 `aborted` 並刪除暫存資料，釋放帳號唯一的 staging 名額（轉換只有建立它的裝置能續傳或提交，裝置沒了它就無法繼續）。不影響帳號的資料。
- **`syncDeviceId` 由伺服器隨機產生**（`<platform>-<12 個十六進位字元>`），不從 `installationId` 推導；沿用既有裝置時保持不變。
- 伺服器只存密鑰的 SHA-256；純密鑰不落地。授權碼的 JSON 只含 `installationId`。
- migration：`00014_device_installation.sql`（`devices.installation_id`、`devices.installation_secret_hash`（32 bytes）、`(user_id, installation_id, installation_secret_hash)` 的部分唯一索引，以及下面 §16 的 refresh 欄位）。00014 尚未發佈，所以直接修改，不另開 00015。
- **網頁登出 `POST /web/logout` 的相容性評估**：新版前端永遠帶 `{"sessionId"}`（在按下登出的當下擷取，重複點擊合併成一次請求；分頁沒有身分時不呼叫伺服器，只清本機狀態）。伺服器對**沒有 body 的請求**仍照網頁工作階段 cookie（第十七輪前為 refresh cookie，`web.md` §1）決定目標（相容尚未更新的前端與外部用戶端）：這是已知的殘餘風險，舊分頁的無 body 登出可能結束同一瀏覽器較新的登入；因為這個 repo 的前端與伺服器同版本發佈，不另設強制帶 `sessionId` 的過渡期。
- **裝置輪詢**：`GET /me/e2ee/handoffs/{id}` 在讀交接列之前先對呼叫者的裝置列取 `FOR SHARE` 並重查 session（與建立、交付相同的授權語意，`LockCallerDevice`），所以同一個安裝重新登入後，舊 session 的輪詢得到 `401`，不會取走已交付的密文。
- **登出與裝置管理的 session 比對**：`POST /auth/logout` 只在呼叫者 token 的 `sid` 仍是裝置目前的 `session_id` 時才撤銷；`DELETE /devices/{id}` 在使用者鎖下重查呼叫者的 session（`LockCaller`），並只在目標的 `session_id` 仍是請求開始時看到的那一個時才撤銷，否則回 `409 conflict`（目標在這段期間重新登入）。網頁 `POST /web/logout` 可帶 `{"sessionId"}`（分頁記住的登入）：與裝置目前的 session 不同就**什麼都不做**（回 `204`，不清 cookie）；沒帶（舊用戶端）維持原行為。這些比對都在裝置列鎖內進行。

## 16. refresh 的寬限期（冪等重試）

目的：refresh 的回應遺失（網路中斷、行程被結束）時，用戶端可以安全地重試，不會被當成重複使用而被登出。重用偵測（出示已被輪替的 token → 撤銷整個裝置）維持不變，只有下面這個例外。

**做法（冪等重試）**
- 第一次輪替（舊 token `T` → 新子 token `C`）時，伺服器把 `C` 用 AES-256-GCM 加密後存在 `T` 的列上（`rotated_child`），同時記下 `C` 的雜湊（`rotated_to`）。金鑰以 HKDF-SHA256 從 `T`（明文）衍生（`info = "shx-refresh-child/v1"`），所以只有持有 `T` 的人能解開，資料庫外洩也拿不到 `C`。加密副本只保留到：`C` 第一次被使用（輪替，在同一個交易內清除 `T` 的副本）、裝置被撤銷（`DELETE /devices/{id}`、登出、重複使用偵測、改密碼等，同一交易內清除該裝置所有列的副本）、或寬限期結束，三者最早者。**保存時間（邏輯與實體要分開看）**：*邏輯上*，伺服器在寬限期（預設 60 秒）之後就不再提供副本（以 `clock_timestamp()` 與 `rotated_at` 判斷），不論背景工作有沒有跑。*實體上*，副本由背景工作 `GCRefreshTokens` 把欄位設為 `NULL`（`UPDATE`，每 `SHINSOU_JOB_INTERVAL` 一次，預設 1 小時，正常情況下，密文最長留在列上「寬限期 + 一個工作間隔」，預設約 61 分鐘；工作遇到被鎖住的忙碌裝置（輪替、登出、登入進行中）會略過它，留待**之後一次成功的執行**處理，所以忙碌裝置的副本可能多留幾個間隔），而 PostgreSQL 的舊版本列要等 autovacuum 才真正回收（備份與 WAL 另計，依備份保留政策）；整列在 `expires_at` 之後由同一個工作 `DELETE`（同樣先鎖裝置列、略過忙碌裝置；仍帶有重試副本的列要等副本清掉才刪，所以寬限期不受 token 自己的到期時間限制）。**背景工作停用或很久不跑**（`SHINSOU_JOB_INTERVAL` 設得極大、行程沒有常駐）時，過了寬限期的密文仍會留在列上，直到下次執行、裝置被撤銷、或 `C` 被使用為止；它仍然無法被取用（邏輯上已失效），而且只有持有 `T` 的人能解開，所以風險只是「資料庫外洩 + `T` 外洩」，沒有擴大。要在實體上盡快清除就維持工作運行或縮短間隔。
- 在寬限期內再次出示 `T`（寬限期從輪替那一刻起算，**不受 `T` 本身的 `expires_at` 限制**：`T` 在輪替後才過期也一樣可以在寬限期內重試；背景工作也不會在寬限期內刪除仍帶有副本的列），**而且 `C` 尚未被使用**，而且請求通過發送者綁定（見下）：伺服器回傳**同一個** `C`，另外重新簽一個 access token（回應格式與一般 refresh 相同）。**可以重試多次，結果都一樣**；不撤銷裝置，也不作廢 `C`，`session_id` 不變。
- `C` 被使用之後（`C` 已輪替成 `D`），任何人再出示 `T` 就是重複使用：撤銷裝置、`401 refresh_token_reused`。所以攻擊者與合法用戶端先後重試 `T` 拿到的是同一個 `C`；其中一方使用 `C`（得到 `D`）之後，另一方再出示 `T` 就會觸發撤銷。出示 `C` 本身是 `C` 自己的重試（`C` 的寬限期內回傳同一個 `D`，之後才是重複使用），所以重用偵測只有在 `T` 被再次出示時才會發現雙方並存。
- 超過寬限期、`T` 不是最近一次被輪替的那一代（`C` 已被使用）、加密副本已不存在、或不符合發送者綁定（見下，缺／錯的安裝密鑰）：一律是重複使用，照舊撤銷。**例外**：請求帶的 `refreshAttemptId` 與第一次輪替記下的相符時，是晚到的同一個嘗試，不撤銷，回 `401 refresh_retry_expired`（見下方「嘗試識別碼與晚到的重送」）。**管道不符不在此列**：下面的管道檢查先於輪替與寬限判斷，回 `401 unauthorized` 且**不撤銷**。
- **寬限期的計算時間點**：輪替寫入的 `rotated_at` 是**輪替當下**的 `clock_timestamp()`（取得裝置列鎖之後），不是交易開始時間；重試判斷也用 `clock_timestamp()`。所以第一次輪替等鎖很久也仍有完整的寬限期，等鎖後立刻重試必定在寬限期內；超過寬限期才出示的是重複使用。
- **簽發管道（channel）**：每個 refresh token 家族記錄簽發它的管道。**第十七輪起，網頁不再使用 refresh token**：網頁端點建立的是不輪替的網頁工作階段（`web_sessions`，見 `web.md` §1），所以新列一律是 `native`，migration `00015` 刪除既有的 `channel = 'web'` 列。欄位與檢查仍保留：原生 `POST /auth/refresh` 只服務 `native`，其他管道（含殘留的舊列）回 `401 unauthorized`，**不**撤銷裝置。`/web/refresh` 不再接受任何 refresh token。輪替時子 token 沿用父列的管道；尚未記錄管道的舊列（欄位為空）一律視為 `native`。
- `SHINSOU_REFRESH_GRACE`（預設 `60s`，已在 `deploy/docker-compose.yml` 與 `.env.example` 公開）設定長度，`0` 關閉（回應的 `refreshGraceSeconds` 為 0，**第 1 列（冪等重試）不成立**）。關閉寬限期**不**關閉第 2 列：識別碼相符且綁定成立的晚到重送仍回 `401 refresh_retry_expired`、不撤銷；其餘仍是第 3 列撤銷。

**發送者綁定**
- 原生 `POST /auth/refresh` 的 body 可帶 `installationSecret`（選填；格式同 §15：43 字元 base64url）。只有它的 SHA-256 與該裝置的 `installation_secret_hash` 以常數時間比對相符時，才能走寬限路徑。缺密鑰（欄位不存在或 `null`）、密鑰不符、或裝置本身沒有雜湊（舊 App 或沒帶安裝密鑰登入的裝置）都**不能**走寬限路徑，照一般重複使用處理。格式錯誤的密鑰（不是 43 字元 base64url，或不是字串）回 `422 validation_failed`。
- **網頁不在此列**：第十七輪起，網頁改用伺服器端、不輪替的網頁工作階段（`web.md` §1）。`POST /web/refresh` 只用工作階段 cookie 換 access token，可以重複、並行呼叫，沒有重複使用偵測，也沒有寬限期的概念。本節的寬限期、加密副本、發送者綁定與 `refreshGraceSeconds` **只適用於原生 App**，行為不變。

**`refreshGraceSeconds`**
- 欄位位置：登入、註冊、Passkey 登入與註冊（`/auth/login`、`/auth/register`、`/auth/passkey/verify`、`/auth/register/passkey/verify`）、`POST /auth/app/token`（`intent` 為 `login` 或 `register`，即回傳 session 時）與 `POST /auth/refresh` 的回應（`Tokens` 物件）。網頁的 `WebTokens`／`WebSession` 不含此欄位。
- 值：整數秒。只有寬限期開啟、**而且**這台裝置有安裝密鑰雜湊時才大於 0（等於 `SHINSOU_REFRESH_GRACE` 取整數秒的無條件捨去，所以不足 1 秒的寬限期回 0，用戶端不重試），否則是 0。**App 只在這個值大於 0 時才重試**同一個 token（並一定要帶 `installationSecret`）。

**嘗試識別碼與晚到的重送（第十八輪，2026-12-06）**

問題：用戶端無法控制請求實際抵達伺服器的時間。例如代理已經收下 POST，直到寬限期結束後才轉給伺服器；或是用戶端取消了請求，但已送出的位元組收不回來。這種晚到的重送在舊規則下會被當成重複使用，撤銷整台裝置。用戶端這邊的安全邊際再大，也無法排除這種情況。

- **請求**：原生 `POST /auth/refresh` 的 body 可以帶 `refreshAttemptId`，選填。格式為 `^[A-Za-z0-9_-]{22,64}$`，也就是至少 16 bytes（128 位元）亂數的 base64url。不是字串或格式錯誤時回 `422 validation_failed`，`null` 等於沒帶。
  - 用戶端對**每一個邏輯上的 refresh 嘗試**（每一個要被換掉的父 token）產生一個識別碼。同一個嘗試的所有重送都沿用它；換到新的父 token 時才產生新的。
- **記錄**：第一次輪替 `T → C` 時，若請求帶了識別碼，伺服器在同一個交易內把 `SHA-256(refreshAttemptId)` 寫進 `T` 列的 `rotated_attempt`。只有第一次輪替會寫入，寬限期內的重試不會改寫它。
  - **只在綁定成立時記錄**：裝置有安裝密鑰雜湊時，只有首次輪替**也帶了正確的安裝密鑰**才寫入 `rotated_attempt`（輪替本身不需要密鑰，行為不變）；沒帶或帶錯密鑰的首次輪替不記識別碼，之後合法端的晚到重送走第 3 列撤銷，不是 `refresh_retry_expired`。沒有雜湊的裝置只看識別碼。
  - **保存期限**：與 `T` 列相同。列在 `expires_at` 之後由 `GCRefreshTokens` 整列刪除（**不是**在寬限期結束或副本清除時；仍帶有重試副本的列要等副本清掉才刪），這不受寬限期或加密副本清除的影響。
  - **裝置撤銷**：撤銷時刪除該裝置未輪替的列並清除副本，已輪替的父列（含 `rotated_attempt`）保留到 `expires_at`；但已撤銷的裝置在判斷順序之前就回 `401 unauthorized`（this device has been signed out），所以撤銷後不論哪一列都不會走到下表。
  - **其他刪除時機**：裝置撤銷、同一裝置重新登入（`claimDevice`）時，列也會被刪除。列不在之後，出示 `T` 一律是無法辨識的 token：`401 unauthorized`，不撤銷任何東西（沿用現行行為）。
  - **為什麼不需要另外保存**：這個期限已經涵蓋 `T` 可能被出示的整段時間。`T` 過期之後本來就換不到任何東西。
- **判斷順序**：再次出示已輪替的 `T` 時，在管道檢查（不符回 `401 unauthorized`，不撤銷）與 `installationSecret` 格式檢查（422）**之後**依序判斷：

  | # | 條件 | 結果 |
  |---|---|---|
  | 1 | 寬限期內、`C` 尚未被使用，而且通過發送者綁定 | 冪等重試，回傳同一個 `C` 加上新的 access token（現行規則，**不要求**識別碼） |
  | 2 | 請求帶了識別碼，`SHA-256` 等於 `T.rotated_attempt`；而且發送者綁定成立（裝置有安裝密鑰雜湊時，密鑰必須相符；裝置沒有雜湊時只看識別碼） | **晚到的同一個嘗試**：不撤銷、不發任何 token，回 `401 refresh_retry_expired`。`C` 與它之後的 token 鏈、`session_id`、裝置都不受影響 |
  | 3 | 其他（沒帶識別碼、識別碼不符、`T.rotated_attempt` 為空、綁定不符） | 重複使用，撤銷裝置，回 `401 refresh_token_reused`（現行規則） |

  第 2 列涵蓋兩種情況：已經超過寬限期，以及仍在寬限期內但 `C` 已經被使用。後者是用戶端早就拿到 `C` 並繼續使用，而一個重複的請求才晚到。
- **竊取偵測不變**：
  - 攻擊者先用竊得的 `T` 輪替時，記下的是攻擊者的識別碼；合法用戶端之後出示 `T` 帶的是自己的識別碼，不符，走第 3 列撤銷。
  - 合法用戶端先輪替之後，攻擊者出示 `T`，要同時有合法用戶端的識別碼與安裝密鑰才會落在第 2 列。即使如此，第 2 列也**不發任何 token**，攻擊者什麼都拿不到。唯一的差別是這次出示不會觸發撤銷。
  - 用戶端只把識別碼保存在本機的同步資料庫，與 refresh token 和安裝密鑰放在一起，所以竊得識別碼的前提，本來就已經是整台裝置的儲存外洩。
- **與 `jti`、GC 的關係**：
  - 第 2 列不簽 access token，所以沒有 `jti`。第 1 列照舊每次簽新的 access token、帶新的 `jti`。
  - `rotated_attempt` 隨列刪除，不需要新的背景工作。
  - 清除 `T` 的加密副本（`rotated_child = NULL`）**不會**清除 `rotated_attempt`。副本沒了之後第 1 列不再成立，但第 2 列仍然有效，直到整列被刪除。
- **能力宣告**：`Tokens` 新增 `refreshAttemptIds: true`，與 `refreshGraceSeconds` 出現在同樣的回應裡。這個欄位一律存在；舊伺服器沒有這個欄位，用戶端應視為 `false`。
  - 用戶端只有在最近一次收到的值是 `true` 時，才依賴第 2 列的保證（見 App ADR §11.15.10）。
  - 舊版 App 不帶識別碼，行為與現在完全相同。
- **網頁不適用**：網頁已改用不輪替的工作階段（`web.md` §1），`/web/refresh` 沒有 body，不讀這個欄位。
- **並行**：refresh 照舊先鎖裝置列再鎖 token 列。同一個嘗試的兩個並行請求中，後到的一個在寬限期內、`C` 未使用時走第 1 列。
- **Migration**：`00016_refresh_attempt.sql`

  ```sql
  -- +goose Up
  alter table refresh_tokens add column rotated_attempt bytea
    check (rotated_attempt is null or octet_length(rotated_attempt) = 32);
  -- +goose Down
  alter table refresh_tokens drop column rotated_attempt;
  ```
- **Postman**（`Auth` 資料夾）：
  - `Refresh token`：body 加上 `refreshAttemptId`（集合變數，pre-request 腳本只在變數為空時產生）。測試腳本檢查 `refreshAttemptIds === true`，並在成功後清掉這個變數。
  - 新增 `Refresh token (late repeat, same attempt)`：用前一個請求的舊 token、同一個識別碼與安裝密鑰，在子 token 已被使用之後送出，期望 `401 refresh_retry_expired`，接著 `GET /me` 仍是 200（沒有撤銷）。
  - 新增 `Refresh token (reuse, other attempt)`：同一個舊 token 換一個識別碼，期望 `401 refresh_token_reused`。
- **伺服器測試要點**：
  - 寬限期內同一個識別碼：回同一個 `C`。
  - 寬限期外同一個識別碼：401 `refresh_retry_expired`，裝置、session 與 `C` 的鏈都還有效。
  - 寬限期內 `C` 已被使用、同一個識別碼：同上，不撤銷。
  - 識別碼不符或沒帶：撤銷。
  - 攻擊者先輪替（識別碼 X），合法者出示（識別碼 A）：撤銷。
  - 裝置有雜湊時，同一個識別碼但安裝密鑰錯誤或缺少：撤銷。
  - 裝置沒有雜湊時，同一個識別碼：401 `refresh_retry_expired`。
  - 識別碼格式錯誤（太短、非 base64url、非字串）：422；`null` 等於沒帶。
  - 加密副本被 GC 清掉之後，同一個識別碼仍是 `refresh_retry_expired`；整列刪除之後是 401 `unauthorized`。
  - `claimDevice` 之後出示舊 `T`：401 `unauthorized`，不撤銷。
  - 寬限期內的第 1 列重試只寫入第一次的識別碼。
  - 並行的同一個嘗試：一個輪替，一個走第 1 列。
  - `/web/refresh` 不受影響。
  - migration 可以往上、往下各跑一次。

**殘餘風險與關閉**
- 在寬限期內，持有 `T`（以及原生請求還要持有安裝密鑰）的人可以取得 `C`；`T` 與安裝密鑰同時外洩，且發生在 `C` 被使用之前、一個寬限期內，攻擊者就能拿到 `C`。重用偵測仍會在其中一方先使用 `C` 之後、另一方再出示 `T` 時撤銷裝置；但先使用的一方（可能是攻擊者）不會被察覺，直到有人再出示 `T`；只要沒有人再出示 `T`，持有 `C` 的雙方會各自沿著同一條 token 鏈走下去。要消除這個窗口：設 `SHINSOU_REFRESH_GRACE=0`（所有重複使用立即撤銷；用戶端遇到遺失的回應只能重新登入），或縮短寬限期。
- 資料庫外洩不會洩漏 `C`（加密，金鑰在 `T`）。
- 並行：refresh 先鎖裝置列再鎖 token 列，同一裝置的重試彼此序列化。migration `00014`：`refresh_tokens.rotated_to`（`C` 的雜湊）、`rotated_child`（加密的 `C`）、`channel`、`rotated_from`（父列的雜湊；清除父列副本以此走索引，不做全表掃描），與部分索引 `refresh_tokens_sealed_idx`（只含仍有副本的列，供背景清除使用）。

**已知限制**
- **交接頁重新整理**：網頁的 `/app-auth`（路徑不分大小寫、可有結尾斜線，與路由一致）在路由啟動前就把網址上的 `device` 參數移除（避免留在歷史與 Referer），所以該頁在使用者操作中被重新整理後，交接資訊已遺失，App 必須重新開啟交接頁。
- **共同外洩窗口**：見上一節「殘餘風險與關閉」：`T` 與安裝密鑰在 `C` 被使用之前、一個寬限期內同時外洩，攻擊者可以取得 `C`，且先使用 `C` 的一方不會被察覺；要消除需設 `SHINSOU_REFRESH_GRACE=0`。
