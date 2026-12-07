# 規格：端對端加密（E2EE v1）

設計背景與威脅模型見 App 儲存庫 `docs/architecture/0015-sync-e2ee-and-passkey.md`。本文件只定義**位元組層級**的格式，Go 參考實作、Kotlin（App）與 TypeScript（網頁）都必須逐位元組一致。

測試向量：[`api/vectors/e2ee.json`](../../api/vectors/e2ee.json)。

**這份格式一旦有使用者資料就不能改。** 任何變更都要換新的前綴（`e2.`、`shx-field/v2` 等）。

## 0. 慣例

- 字串一律 UTF-8，沒有 BOM。`|` 是字面上的分隔符號（0x7C）。
- `userId`：小寫、帶連字號的 UUID 字串，例如 `0b7c…-…`。
- `b64u(x)`：base64url，**不補 `=`**（RFC 4648 §5）。解碼時拒絕補位、換行、空白、非字母表的字元，以及尾端非零的多餘位元（Go 的 `base64.RawURLEncoding` 預設會忽略 `\r\n`，必須自行擋掉；請用 Strict 模式）。
- `hex(x)`：小寫十六進位。
- `dec(n)`：十進位，不加前導零。
- `B2b(key, msg)`：BLAKE2b，輸出 32 bytes。有 key 時用 keyed 模式（libsodium `crypto_generichash`，Go `blake2b.New256(key)`），沒有 key 時就是一般雜湊。
- `AEAD(k, nonce, pt, ad)`：XChaCha20-Poly1305-IETF。nonce 24 bytes，tag 16 bytes 接在密文後面（libsodium `crypto_aead_xchacha20poly1305_ietf_*`，Go `chacha20poly1305.NewX`）。
- 每次加密的 nonce 都用 CSPRNG 產生 24 bytes。只有測試向量會固定 nonce。

## 1. 子金鑰衍生

```
subkey(key, ctx, id) = B2b(key, "shx-kdf/v1|" + ctx + "|" + dec(id))
```

`key` 必須是 32 bytes。這裡刻意不用 libsodium 的 `crypto_kdf_derive_from_key`，因為 Go 的 `x/crypto/blake2b` 不支援 salt 與 personal 參數。

| 名稱 | 定義 | 用途 |
|---|---|---|
| `K_field` | `subkey(AMK, "field", 1)` | 欄位信封 |
| `K_index` | `subkey(AMK, "index", 1)` | 盲化記錄鍵 |
| `K_check` | `subkey(AMK, "check", 1)` | 金鑰驗證碼 |
| `K_rec` | `subkey(recoveryKey, "recovery", 1)` | 復原金鑰 wrap |
| `K_prf` | `subkey(prfOutput, "prf", 1)` | PRF Passkey wrap |

`AMK` 是 32 bytes 的隨機值。每換一個 epoch 就產生一把新的 AMK。

## 2. 帳號模式

`encryption ∈ { none, e2ee, e2ee_blinded }`。`epoch` 是正整數，等於伺服器上的 `users.sync_epoch`。

## 3. 記錄鍵

- `none` 與 `e2ee`：鍵與目前格式相同（見 `records.md`）。以下把這個鍵稱為**標準鍵**。
- `e2ee_blinded`：

```
key = "b" + hex(B2b(K_index, "shx-key/v1|" + kind + "|" + standardKey))
```

結果共 65 個字元，符合 `^b[0-9a-f]{64}$`。`kind` 用原本的記錄種類（`library`、`unit`…）。`unit` 的 `standardKey` 就是 `UnitHash`。

## 4. 欄位信封

每個欄位值 `v`（任意 JSON 值）在線上一律以**JSON 字串**傳送：

```
pt  = v 的 JSON 文字（UTF-8）
ad  = "shx-field/v1|" + userId + "|" + kind + "|" + key + "|" + fieldName + "|" + clock
ct  = AEAD(K_field, nonce, pt, ad)
值  = "e1." + dec(epoch) + "." + b64u(nonce || ct)
```

- `key` 是線上實際送出的鍵：`e2ee` 模式下是標準鍵，`e2ee_blinded` 模式下是盲化鍵。
- `clock` 是這個欄位在線上送出的 HLC 字串，必須和 `clocks[fieldName]` 逐字相同。
- 伺服器的格式檢查：`^e1\.[1-9][0-9]{0,9}\.[A-Za-z0-9_-]{55,}$`。nonce 加 tag 共 40 bytes，明文最少 1 byte，所以 b64u 後至少 55 個字元。另外，epoch 必須等於 `users.sync_epoch`。
- `pt` 不要求正規化。解密後依 JSON 解析即可；向量會固定 `pt` 的位元組。
- 解密失敗（tag 錯、epoch 不是目前 epoch、b64u 無效）時，**只捨棄該欄位**，不要中斷整批同步。
- `deleted` 與 `cleared` 暫存器**不**加密。

### 4.2 加密記錄的大小與欄數上限

明文帳號一筆記錄的 `fields` 編碼後最多 16 KiB（`MaxFieldsBytes = 16384`），最多 64 個欄位（`sync-semantics.md`）。加密後每個值都比明文大，所以 `encryption != none` 的帳號改用：

```
MaxEncryptedFieldsBytes = 131072       // 128 KiB，internal/lww.MaxEncryptedFieldsBytes
欄數上限 64，不計入保留欄位 ident        // 盲化記錄最多 64 個一般欄位 + ident
```

「編碼後」指 `fields` 物件以緊湊 JSON（無空白）序列化後的位元組數；超過時 push 回 `rejected:invalid_record`，轉換的暫存上傳回 `rejected:too_large`（§10.3.5）。

**位元組數的定義與權威。** 位元組數以伺服器 Go `encoding/json.Marshal` 的輸出為準：物件的鍵依位元組序排序、沒有空白，字串裡的 `<`、`>`、`&`、U+2028、U+2029 會被跳脫成 `<` 這類 6 個位元組。其他語言的序列化器通常不做這種跳脫，所以算出來會偏小。信封只含 `[A-Za-z0-9_.-]`，因此加密帳號的密文大小在各語言都一樣，差異只出現在明文值（`none` 帳號，或轉回 `none` 時上傳的內容）。

- **伺服器是唯一的權威。** 用戶端在一般 push 之前的大小預檢，只是為了提早停放過大的記錄（不送出），必須保守估計：上述字元一律算 6 bytes。
- 轉換**不需要**用戶端預檢。暫存上傳（§10.3.5）會逐筆用伺服器的算法驗證，在提交之前就回報哪幾筆超過上限。

**`ident` 明文上限（用戶端義務）**：`ident` 的明文（用戶端以緊湊 JSON 序列化，字串含 JSON 跳脫後的 UTF-8 位元組）最多 **49152** bytes。伺服器看不到明文，無法檢查，只能用上面的總量上限擋住過大的密文。

**推導。** 明文長 `n` bytes 的欄位，信封字串長度（epoch 最多 10 位數、b64u 無填充、nonce 24、tag 16）：

```
|env(n)| = 3 + 10 + 1 + ceil(4 · (n + 40) / 3)
```

一筆記錄有 `k` 個欄位、欄位名長 `L_i`，`fields` 的緊湊 JSON 大小：

```
S_plain  = 2 + Σ (L_i + 3 + n_i) + (k − 1)               // 名稱與值各一對引號、一個冒號，再加逗號與大括號
S_cipher = 2 + Σ (L_i + 3 + 2 + |env(n_i)|) + (k − 1)    // 值是字串，已含引號；信封只含 [A-Za-z0-9_.-]，不需跳脫
```

- **一般欄位（e2ee 與盲化共用）**：合法明文記錄 `S_plain ≤ 16384`、`k ≤ 64`。`S_cipher` 在 `k = 64`、名稱最短（26 個一位字母，其餘 38 個兩位，`ΣL = 102`），而且明文預算全部用完時最大。這時 `N = Σ n_i = 16384 − 2 − Σ(L_i + 3) − (k − 1) = 16025`。
  - 把 `ceil` 寫成 `ceil(4m/3) = (4m + δ)/3`，其中 `m = n + 40`。`δ` 只看 `n mod 3`：`n ≡ 0` 時 `δ = 2`，`n ≡ 1` 時 `δ = 1`，`n ≡ 2` 時 `δ = 0`。
  - 單看一個欄位，`n ≡ 0 (mod 3)` 的進位最大。但 `N = 16025 ≡ 2 (mod 3)`，所以各欄 `n_i mod 3` 的總和至少是 2，**不可能每欄都是 `n_i ≡ 0`**。
  - 最佳分配是 63 欄 `≡ 0`、1 欄 `≡ 2`，或 62 欄 `≡ 0`、2 欄 `≡ 1`。兩者都得到 `Σδ = 126`，`Σ ceil(…) = (4 · (16025 + 40 · 64) + 126) / 3 = 24 822`。
  - 代回 `S_cipher = 2 + ΣL + 64 · (3 + 2 + 14) + 24 822 + 63`，**確切值 26 205 bytes**（已用上式窮舉驗證）。
- **`ident`（僅盲化）**：明文上限 49152 → `|env| = 14 + ceil(4 · 49192 / 3) = 65 604`，欄位本身 `5 + 3 + 2 + 65 604 = 65 614` bytes，加逗號 65 615。
- **盲化最壞總和**：`26 205 + 65 615 = 91 820` bytes。

**取值：131072 = 2^17。** 它高於最壞的 91 820 bytes，並留有餘裕（約 39 KB）；32 768 與 65 536 都不夠（`ident` 明文 49152 單獨就要 65 614）。若將來改變欄位上限或 `ident` 上限，必須重新推導這個常數。實作的測試以實際最壞記錄（64 個最大一般欄位加 49152 bytes 的 `ident`）驗證邊界。

### 4.1 保留欄位 `ident`（僅 `e2ee_blinded`）

`ident` 是一般的加密欄位，明文是：

```json
{"v":1,"key":"<標準鍵>","work":<WireWork 或 null>,"unitRemoteId":"<字串>" 或 null}
```

- **首次推送、`work` 描述改變、以及復活（`deleted` 由 `true` 變回 `false`）時，都必須送出 `ident`**，時鐘取當下的 HLC；其他更新（只改某個欄位）不需要重送。伺服器合併後，若盲化帳號的記錄是有效的（`deleted` 不是 `true`）而沒有 `ident`，該筆回 `rejected:e2ee_key`，狀態不變；刪除（tombstone）本身不需要 `ident`。復活時舊的 `ident` 可能已被 `cleared` 清掉，所以一律重送。
- 新裝置拉到盲化記錄時，`ident` 是唯一能還原「這筆記錄是哪部作品」的資料。解不開 `ident` 的記錄，整筆都不套用。
- 盲化帳號的 push **不可**帶頂層的 `works`、`work`、`unitRemoteId`。

## 5. Keyring

伺服器把 keyring 當成不透明的 JSON 儲存，只驗證第 5.3 節列出的結構。

```json
{
  "v": 1,
  "epoch": 3,
  "mode": "e2ee_blinded",
  "check": "<b64u 16 bytes>",
  "wraps": [
    { "type": "recovery",   "id": "<b64u 8 bytes 隨機>", "nonce": "<b64u 24>", "ct": "<b64u 48>", "createdAt": "RFC3339" },
    { "type": "passphrase", "id": "<b64u 8 bytes 隨機>", "nonce": "…", "ct": "…", "createdAt": "…",
      "kdf": { "alg": "argon2id13", "t": 3, "m": 262144, "p": 1, "salt": "<b64u 16>" } },
    { "type": "prf",        "id": "<b64u(credentialId)>", "nonce": "…", "ct": "…", "createdAt": "…", "label": "iCloud 鑰匙圈" }
  ]
}
```

### 5.1 驗證碼

```
check = b64u( B2b(K_check, "shx-check/v1|" + userId + "|" + dec(epoch))[0:16] )
```

### 5.2 Wrap

```
ad = "shx-wrap/v1|" + userId + "|" + dec(epoch) + "|" + type + "|" + id
ct = AEAD(K_wrap, nonce, AMK, ad)        // 32 + 16 = 48 bytes
```

各 `type` 對應的 `K_wrap`：

- **recovery**：`K_rec`。
- **passphrase**：`Argon2id v1.3(password = NFC(密語) 的 UTF-8, salt, t, m KiB, p=1, outLen=32)`。
  - 等同 libsodium 的 `crypto_pwhash`，參數 `opslimit=t`、`memlimit=m*1024`、`ALG_ARGON2ID13`；也等同 Go 的 `argon2.IDKey`。
  - 預設 `t=3, m=262144`（256 MiB）。記憶體不足的裝置可以用 `t=2, m=65536`。
  - 解鎖時以 wrap 內記錄的參數為準。
  - 伺服器拒絕 `m < 65536`、`t < 2`、`p != 1`，也拒絕 `m > 1048576`（1 GiB）與 `t > 10`，避免惡意 keyring 讓用戶端耗盡記憶體或時間。`alg` 必須是 `argon2id13`，`salt` 解碼後 16 bytes。
- **prf**：`K_prf`，見第 7 節。

解鎖成功的條件：unwrap 成功，**而且**用得到的 AMK 重新計算出的 `check` 與 keyring 上的相同。

### 5.3 伺服器驗證

- `v == 1`。
- `epoch == users.sync_epoch`，`mode == users.encryption`。
  - 例外是轉換的 keyring 草稿（§10.3.3）：它要求 `epoch == fromEpoch + 1`、`mode == to`。
  - 草稿在建立轉換與提交時各驗證一次，其餘規則相同。
- `check` 解碼後是 16 bytes。
- `wraps` 有 1 到 32 筆，且**至少一筆是 `recovery`**。
- 每筆 wrap：
  - `type` 是 `recovery`、`passphrase`、`prf` 其中之一。
  - `(type, id)` 不重複。
  - `recovery`、`passphrase` 的 `id` 解碼後必須是 8 bytes；`prf` 的 `id` 解碼後是 1 到 1023 bytes。
  - `createdAt` 必須是合法的 RFC 3339 時間。
  - `nonce` 解碼後是 24 bytes，`ct` 解碼後是 48 bytes。
  - `passphrase` 必須帶第 5.2 節範圍內的 `kdf`。
  - `prf` 的 `id` 必須對應到該使用者名下、`prf_capable` 的 Passkey。
  - `label` 最多 64 個字元。
- 整份文件不超過 16 KiB，**以權威編碼（下述的正規化結果）的位元組數為準**，不是請求的原始位元組：請求裡的空白與跳脫是用戶端的選擇，不算內容。權威編碼是驗證後依結構成員順序輸出的緊湊 JSON，**不做 HTML 跳脫**（`<`、`>`、`&` 維持一個位元組，不變成 `\u003c` 這類 6 個位元組）。為了不讓解析器處理過大的輸入，請求本身另有寬鬆上限（32 KiB，超過回 `413 payload_too_large`）。開始（§10.3.3）、提交（§10.3.6）、`PUT /me/e2ee/keyring` 與移除 prf wrap 的草稿更新都用同一個編碼量測與儲存，經 `jsonb` 往返後再正規化仍得到相同的文件。
- **JSON 必須無歧義**：任何層級（頂層、`wraps[]` 的元素、`kdf`）出現重複的成員名稱，或成員名稱只差大小寫（含已知欄位的大小寫變體，例如 `Wraps`、`Type`），都回 `422 invalid_keyring`。Go 的 `encoding/json` 取最後一個重複鍵並以大小寫不敏感比對欄位名，而 Postgres `jsonb` 取最後一個但大小寫敏感，兩者可能讓「驗證的」和「儲存的」不是同一份文件（例如用來繞過移除 wrap 需要近期驗證的檢查）。
- **儲存的是驗證後重新序列化的結構**，不是請求的原始位元組：伺服器把請求解析成結構、驗證、再序列化，比對既有 wrap（第 10.2 節）與寫入資料庫都用這份結構。未知的額外欄位會被忽略（向前相容），**但不會被儲存**；伺服器不驗證 `check` 的內容，也無法驗證。

## 6. 復原金鑰

- 原始值 `rk` 是 32 bytes 的隨機值。
- 顯示時，計算 `rk || B2b(nil, "shx-rk/v1|" + b64u(rk))[0:2]`（共 34 bytes），轉成 Crockford Base32（大寫，字母表 `0123456789ABCDEFGHJKMNPQRSTVWXYZ`，取 MSB-first，最後不足 5 bits 的部分補 0），得到 55 個字元。每 5 個字元一組、用 `-` 連接，共 11 組。
- 解析時：
  - 忽略大小寫、空白和 `-`；出現任何非 ASCII 字元就拒絕。
  - `O` 視為 `0`；`I`、`L` 視為 `1`。
  - 長度必須是 55 個字元。
  - 最後 3 bits 的補位必須是 0（34 bytes = 272 bits，55 個字元 = 275 bits）。
  - 檢查碼不符就拒絕，並告訴使用者「可能抄錯了」。

## 7. PRF Passkey

- **PRF 的輸入**（WebAuthn `prf.eval.first`）：`salt = SHA-256("shinsou-e2ee-prf-v1|" + b64u(webauthnUserHandle))`，32 bytes。
- **金鑰衍生**：`K_prf = subkey(prfOutput, "prf", 1)`。`prfOutput` 是認證器回傳的 `results.first`（32 bytes）。
- **瀏覽器交接時**，網頁要把 `K_prf` 封給 App 的一次性公鑰 `epk`（X25519，32 bytes）：
  ```
  sealedPrf = b64u( crypto_box_seal( "shx-prf/v1|" + b64u(credentialId) + "|" + b64u(K_prf), epk ) )
  ```
  - App 解開後，必須確認前綴，以及 credentialId 和授權碼回應中的 `credentialId` 相同。
  - Go 端對應 `box.SealAnonymous`。
- `sealedPrf` 與 `sealed`（第 8 節）使用 `crypto_box_seal`，每次加密都會用隨機臨時金鑰，**無法**跨語言重現密文；測試向量只提供一筆已知密文與收件者私鑰，實作只需驗證「解開」。

## 8. 裝置轉移

- 新裝置產生 X25519 金鑰對 `(npk, nsk)`，並把 `b64u(npk)` 交給 handoff 信箱。
- **SAS**：`dec( uint32_be( B2b(nil, "shx-sas/v1|" + b64u(npk))[0:4] ) mod 1000000 )`，左邊補 0 到 6 位數。
  - 兩台裝置各自計算並顯示，由使用者確認一致。
  - 用 QR 碼直接傳 `npk` 時，可以不比對 SAS。
- 舊裝置送出：`sealed = b64u( crypto_box_seal( "shx-handoff/v1|" + userId + "|" + dec(epoch) + "|" + b64u(AMK), npk ) )`。
- 解開後的明文以 `|` 分成 4 段，`epoch` 必須是不含前導零的十進位；`userId` 不含 `|`。
- 新裝置解開後，必須檢查 `userId` 和 `epoch`，再用第 5.1 節的 `check` 驗證 AMK。

## 9. 請求標頭與錯誤碼

- 支援 E2EE 的用戶端在所有 `/api/v1/sync/*` 請求加上 `Shinsou-E2EE: 1`。

| 狀況 | 回應 |
|---|---|
| `encryption != none`，但請求沒有帶標頭 | `409 e2ee_client_required` |
| `e2ee=required` 實例上的 `none` 帳號呼叫 `POST /sync/push`（「待設定」） | `409 e2ee_setup_required` |
| 同一個「待設定」帳號呼叫 `GET /sync/changes` | 同樣回 `409 e2ee_setup_required`。遷移需要的明文快照改由轉換的來源端點（§10.3.4）讀取：它綁定一個已通過近期驗證的轉換，所以 `sync/*` 不再需要「唯讀例外」 |
| 欄位值不是合法信封 | push 結果中該筆為 `rejected:e2ee_plaintext` |
| 信封的 epoch 不是目前 epoch | push 結果中該筆為 `rejected:e2ee_epoch` |
| 盲化帳號的 key 不符合格式，或記錄帶了 `work`、`unitRemoteId` | push 結果中該筆為 `rejected:e2ee_key` |
| 盲化帳號的 push 帶了非空的頂層 `works` | `422 e2ee_key`（整個請求不處理） |

- 標頭與政策檢查套用在 `POST /sync/push` 與 `GET /sync/changes`，先於 410 與批次重送的判斷。
- **push 在解碼 body 之前先檢查狀態**：有帶 `Shinsou-E2EE-Epoch` 時，handler 先用非交易的快速查詢比對帳號目前的狀態（以及 `e2ee_client_required`／`e2ee_setup_required`）。不符就直接回 `409 e2ee_state_mismatch`，回應帶 `Connection: close`。
  - **保證的範圍**：handler **不解碼、不寫入** request body，也不會把它交給任何處理邏輯。
  - **不保證的部分**：底層 transport 完全沒讀到 body。HTTP 伺服器與前面的反向代理在 handler 執行前，可能已經從連線讀入部分或全部 body（請求緩衝、TLS 記錄、HTTP/2 的流量控制視窗），關閉連線時也可能先讀完剩下的內容再丟棄。
  - 交易內仍保留原本在使用者列鎖之下的最終檢查。
  - **已知限制**：這個快速檢查只縮小、不消除明文抵達伺服器的時間窗。檢查通過後、交易取得鎖之前，狀態仍可能被另一台裝置切換，這時 body 已經讀進記憶體。交易內的檢查仍會拒絕寫入，所以明文不會被儲存，但它確實傳到了伺服器。
  - 要完全避免，只能靠用戶端在送出前確認帳號狀態。另一台裝置的轉換在提交（§10.3.6）的那一刻才生效，用戶端無法事先得知，所以這個時間窗無法消除。
- **狀態前置條件 `Shinsou-E2EE-Epoch: <mode>:<epoch>`**（`POST /sync/push` 與 `GET /sync/changes` 都接受；push 在 `epoch > 0` 時必填，見下）：`mode` 是帳號的 `encryption`（`none`、`e2ee`、`e2ee_blinded`），`epoch` 是 `sync_epoch`，例如 `none:0`、`e2ee:3`、`e2ee_blinded:4`。用戶端送出它所相信的帳號狀態：
  - 沒帶：`GET /sync/changes` 與 **epoch 為 0 的帳號**的 `POST /sync/push` 維持舊行為（不檢查，相容舊用戶端）。**`sync_epoch > 0` 的帳號（曾經切換或重設過）的 push 必須帶這個標頭**，沒帶回 `409 e2ee_state_mismatch`（附 `encryption` 與 `epoch`），整個請求不寫入。原因：沒帶標頭的舊用戶端無從得知帳號已被切換或重設，它舊 epoch 的內容（明文或舊信封）不可以合併進新狀態（例如帳號 `e2ee → none` 後，舊裝置以 `since=0`、沒有標頭重送，會略過 floor 與已被清掉的冪等回應）。這個檢查與 handler 的快速檢查（body 解碼前）和交易內的最終檢查是同一個規則。`GET /sync/changes?since=0` 的完整重拉不需要標頭。
  - 格式錯誤（只有一個標頭、`mode` 不在三個值內、`epoch` 不是 1–9 位的十進位非負整數）：`400 bad_request`。
  - 帶了但與帳號目前的 `encryption`／`sync_epoch` 任一不同：`409 e2ee_state_mismatch`，錯誤內容附目前的 `"encryption"` 與 `"epoch"`，**整個請求完全不寫入**。
  - 檢查順序（與 `sync-semantics.md` §7 一致，也是實作的順序）：`e2ee_client_required`／`e2ee_setup_required` → `e2ee_state_mismatch` → **已合併批次的重送**（回傳當初保存的回應）→ `410 resync_required`。也就是說，重送一個已經合併過的批次時，狀態與政策檢查仍然先做，但不會因為游標落後而回 410；用戶端下一次拉取才會收到 410。
  - push 的比對與寫入在**同一個交易內、鎖住使用者列之後**進行，和轉換的提交（§10.3.6）用同一把鎖，因此兩者串行化。帶著舊狀態的 push 不論和提交誰先拿到鎖，都不會在提交之後寫入舊狀態的資料。
  - 用途：用戶端在解鎖或切換模式前讀到的狀態，可能在送出前已被另一台裝置改變（例如從明文轉成 E2EE，或換了 epoch）。沒有這個標頭，舊狀態的 push 可能在轉換之後寫入明文記錄。
  ```json
  { "error": { "code": "e2ee_state_mismatch", "message": "…", "encryption": "e2ee", "epoch": 3 } }
  ```
- `GET /sync/stream` 不檢查（瀏覽器的 WebSocket 無法加標頭，而且它只傳 seq 與事件）。
- 信封檢查先看每個值是不是合格的字串信封（值的 JSON 文字必須就是 `"<信封>"`，不含跳脫），再比對 epoch；同一筆記錄同時有兩種問題時回 `rejected:e2ee_plaintext`。

## 10. API（線上格式）

App（E3）和伺服器（E2）都以本節為準，OpenAPI 必須與本節一致。所有端點都要登入；標示「需近期驗證」的端點，在 5 分鐘內沒有 reauth 時回 `403 reauth_required`（reauth 的做法見 `passkey.md`）。

### 10.1 狀態

`GET /api/v1/me/e2ee` → `200`，回應帶 `ETag: "<keyring version>"`；keyring 不存在時，回應不帶 `ETag`。回應的各個部分（帳號狀態、keyring、`lastResetEpoch`、`transition`）在同一個 `REPEATABLE READ` 唯讀快照內讀出。

```json
{
  "encryption": "none" | "e2ee" | "e2ee_blinded",
  "epoch": 0,
  "keyring": { …第 5 節… } | null,
  "keyringVersion": 0,
  "lastResetEpoch": 0,
  "policy": { "mode": "disabled" | "optional" | "required",
              "blinding": "user" | "required" | "disabled",
              "social": "disclose" | "disabled" },
  "transition": { "id": "…", "to": "e2ee_blinded", "epoch": 4, "deviceName": "Pixel 9",
                  "own": true, "createdAt": 1764200000000, "expiresAt": 1764286400000 } | null
}
```

`lastResetEpoch` 是帳號最近一次重設（§10.4）之後的 epoch，從未重設為 `0`。任何裝置（包括離線很久、一次跳過好幾個 epoch、或程式重啟後的裝置）都可以用它判斷：自己上次同步的 epoch（`appliedEpoch`）到現在之間有沒有發生過重設，`lastResetEpoch > appliedEpoch` 就是有。重設丟棄了伺服器上的資料，不是舊資料的忠實轉寫，§10.5 的「忘掉遠端鍵、重新拉取並對帳」不適用於跨過重設的裝置，要依重設後的狀態重新決定本機資料的去留。它也出現在提交與重設的回應與 `410` 的錯誤內容（見各節）。**串流事件只帶 `epoch` 與 `reset`，不帶 `lastResetEpoch`**：用戶端收到 `e2ee_transition` 事件後，應回讀 `GET /me/e2ee` 取得 `lastResetEpoch`（以及目前的狀態與 keyring）再決定本機處理。

`transition` 是這個帳號**進行中**（`staging`）的轉換摘要（§10.3），沒有時為 `null`。`own` 表示呼叫者的裝置是不是建立者。UI 用它顯示「另一台裝置正在切換加密」並提供中止。已結束的轉換不出現在這裡。

登入（`/auth/login`、`/auth/passkey/verify`、`/auth/app/token` 等）與 `GET /api/v1/me` 的 `user` 物件裡，另外加上 `encryption` 與 `epoch` 兩個欄位。

### 10.2 更新 keyring

`PUT /api/v1/me/e2ee/keyring`

- 請求標頭：`If-Match: "<keyringVersion>"`。
- 請求內容：完整的 keyring JSON。
- 成功回 `200 { "keyringVersion": n }`。
- 錯誤：

| 狀態碼 | 錯誤碼 | 情況 |
|---|---|---|
| `412` | `keyring_conflict` | 版本不符 |
| `422` | `invalid_keyring` | 不符合第 5.3 節 |
| `409` | `e2ee_not_enabled` | 帳號未啟用 E2EE |

- 缺少 `If-Match` 回 `428 precondition_required`；`If-Match` 不是帶引號的整數回 `400 bad_request`。`412 keyring_conflict` 的錯誤內容附目前的 `keyringVersion`。成功的回應也帶 `ETag`。
- 移除或**改動**既有 wrap（`type`、`id`、`nonce`、`ct`、`kdf` 任一不同），或改動 `check`，都需要近期驗證；只新增 wrap（含改 `label`、`createdAt`）不需要，因為新增需要 AMK，本身就證明了持有金鑰。把既有 wrap 的密文換掉會讓使用者鎖在外面，所以和移除同等對待。（原文只寫「移除 wrap」，沒有涵蓋覆寫。）

### 10.3 切換模式：暫存後一次提交（staged transition）

所有改變 `encryption` 或 `sync_epoch` 的操作都走這個流程。只有重設（§10.4）例外，因為它本來就是丟棄資料。

涵蓋的轉換：

- `none → e2ee`、`none → e2ee_blinded`
- `e2ee ↔ e2ee_blinded`
- 金鑰輪替（同模式，epoch 加一）
- `e2ee* → none`（解密回明文）

流程分三步：

1. **開始**：伺服器建立一個轉換與它的暫存區，舊資料原封不動。
2. **上傳**：用戶端讀出舊 epoch 的每一筆記錄，轉成新 epoch 的**完整狀態**後上傳到暫存區，伺服器逐筆驗證。
3. **提交**：伺服器在單一交易內確認暫存區和舊資料一一對應，然後原子地以暫存區取代舊資料。

在提交之前，其他裝置照常以舊 epoch 同步；失敗或中止時，舊資料完全不受影響。

舊的 `POST /api/v1/me/e2ee/transition`（一次清空、再由用戶端回填）與它的 `expectedSeq`／`seq_conflict` **已移除**。這個分支尚未發佈，不保留相容路由；舊路徑回 `404`。

#### 10.3.1 名詞

- **來源記錄**：提交當下，該使用者 `sync_records` 裡的每一筆（舊 epoch），以 `(kind, key)` 識別，含墓碑。
- **暫存記錄**：用戶端上傳的、某一筆來源記錄在新 epoch 的完整狀態，以它的來源 `(source.kind, source.key)` 識別。每筆來源記錄最多一筆暫存記錄。
  - 暫存記錄帶著它所根據的來源版本 `source.seq`。
  - 也可以是一筆明確的「省略」（`omit`，見 §10.3.5）。
- **齊全**：每一筆來源記錄都有一筆暫存記錄，而且 `source.seq` 等於來源記錄目前的 `seq`。
  - 對應關係由**來源鍵**決定，不靠新鍵。新鍵可能改變（盲化的 key 隨 `K_index` 改變），伺服器不需要、也無法從新鍵推回來源。

#### 10.3.2 轉換物件

```json
{
  "id": "6f0c…",
  "state": "staging" | "committed" | "aborted" | "expired",
  "from": "e2ee", "to": "e2ee_blinded",
  "fromEpoch": 3, "epoch": 4,
  "deviceId": "…", "deviceName": "Pixel 9",
  "createdAt": 1764200000000, "expiresAt": 1764286400000, "closedAt": null,
  "progress": { "sourceRecords": 1200, "staged": 1180, "omitted": 2, "omittedFields": 0,
                "pending": 18, "stagedBytes": 5242880, "maxStagedBytes": 1073741824 },
  "result": null | { "encryption": "e2ee_blinded", "epoch": 4, "keyringVersion": 7, "seq": 1325, "lastResetEpoch": 0 }
}
```

- `id` 由用戶端產生（UUID）；`epoch = fromEpoch + 1`。
- 時間欄位一律是 Unix 毫秒。
- `progress` 只在 `staging` 時計算，其餘狀態為 `null`。`pending` 是「沒有暫存記錄，或暫存記錄的 `source.seq` 已過時」的來源記錄數。
- `result` 只在 `committed` 時有值，內容與當初提交的回應相同。

**狀態與保存期限：**

| 狀態 | 進入條件 | 暫存資料 | 物件保存 |
|---|---|---|---|
| `staging` | 開始 | 保留 | — |
| `committed` | 提交成功 | 在提交交易內刪除 | 30 天後由 jobs 刪除 |
| `aborted` | 中止（§10.3.7） | 立即刪除 | 30 天 |
| `expired` | 閒置逾期 | jobs 刪除 | 30 天 |

- **逾期**：`expiresAt = min(最後一次成功上傳或開始的時間 + 24 小時, createdAt + 72 小時)`。到期與續期都以**取得鎖之後**的資料庫時間（`clock_timestamp()`）判定，不是交易開始時間：等鎖期間跨過截止時間的上傳、提交一律回 `409 transition_closed`（`state: "expired"`），不會寫入。
- 物件刪除後查詢回 `404`，用戶端改用 §10.3.8 的退路判斷。
- 帳號刪除、建立轉換的裝置被刪除（`devices` 外鍵 `on delete cascade`）、重設（§10.4）時，該使用者的轉換連同暫存資料一併刪除（不分狀態）。

#### 10.3.3 開始

`POST /api/v1/me/e2ee/transitions`（需近期驗證；同內容的重送除外，見下方）

```json
{ "id": "<UUID>", "to": "none" | "e2ee" | "e2ee_blinded", "fromEpoch": 3, "keyring": { … } | null }
```

- `id` 由用戶端產生（UUID）。用戶端必須在送出**之前**把 `id` 與新 AMK 存進本機安全儲存，這樣回應遺失時才能用同一個 `id` 確認結果（§10.3.8）。
- `to != none` 時必須附上 keyring 草稿：`epoch = fromEpoch + 1`、`mode = to`，其餘依 §5.3 驗證。`to == none` 時 `keyring` 必須是 `null`。
- `to` 等於目前的模式就是金鑰輪替。`none → none` 回 `409 e2ee_not_enabled`。
- **政策**不允許時回 `403 e2ee_policy`：
  - `mode=disabled` 時不能轉到加密模式（但已加密的帳號可以轉回 `none`）。
  - `mode=required` 時不能轉到 `none`。
  - `blinding=required` 時不能轉到 `e2ee`。
  - `blinding=disabled` 時不能轉到 `e2ee_blinded`。
- 同一位使用者同時最多一個 `staging` 轉換（資料庫唯一索引）。已有一個時回 `409 transition_in_progress`，錯誤內容附它的摘要（同 §10.1 的 `transition`）。要換手，先中止它（§10.3.7）。

**檢查順序**：

1. 已有同一使用者、同一 `id` 的轉換時：
   - 內容相同（同裝置、同 `to`、同 `fromEpoch`、正規化後的 keyring 相同）→ 回 `200` 與目前的轉換物件（**不論狀態**），不要求近期驗證。重送不會揭露任何新東西，而且回應遺失後重送常常已經超過 5 分鐘。
   - 「內容相同」以**開始當時保存的請求指紋**比對（裝置、`to`、`fromEpoch` 與正規化 keyring 的 SHA-256，存在 `request_hash`），不是比對現在的草稿：草稿會因為刪除 Passkey 而移除對應的 `prf` wrap（§10.3.10），但同內容的重送仍然回 `200`。
   - 內容不同 → `409 transition_id_conflict`。
   - `id` 的範圍是帳號：對外識別是 `(user_id, id)`，**別的使用者可以使用同一個 `id`**，互相看不到、也不會衝突（不洩漏某個 id 是否存在於別的帳號）。內部以另一個主鍵 `pk` 引用。
   - 交易內（`users` 鎖之後）會再判斷一次，**先於近期驗證**：重送等鎖期間 reauth 逾期，仍回 `200`。
2. 近期驗證（`403 reauth_required`）。
3. 請求格式（`422 validation_failed`）。
4. 政策（`403 e2ee_policy`）。
5. 交易內，先取得政策的共用 advisory lock（§10.3.10），再 `users FOR UPDATE`；依序檢查：同 `id` 重送（見上）、近期驗證（`403 reauth_required`，以鎖內讀到的 `reauth_at` 為準）、政策（**從資料庫讀取的有效值**，不是記憶體快取），然後：
   - `fromEpoch`（`409 epoch_conflict`，附目前的 `epoch`）
   - `none → none`（`409 e2ee_not_enabled`）
   - 已有 `staging` 轉換（`409 transition_in_progress`）
   - keyring（`422 invalid_keyring`）
6. 寫入轉換列與稽核紀錄 `e2ee.transition_start`。

成功回 `201` 與轉換物件。交易提交後發出事件 `{"event":"e2ee_transition_pending"}`（不認得的用戶端忽略）。

#### 10.3.4 讀取來源

`GET /api/v1/me/e2ee/transitions/{id}/source?after=<seq>&limit=<n>&pending=true|false`

- 只有建立轉換的裝置能呼叫，其他裝置或使用者一律 `404`。
- 轉換不是 `staging` 時回 `409 transition_closed`，附 `state`；帳號的 `encryption`／`sync_epoch` 已不等於轉換的 `from`／`fromEpoch` 時回 `409 epoch_conflict`。
- **一頁就是一份快照**：授權（session）、轉換的狀態、帳號的 epoch 與這一頁的來源記錄，在同一個 `REPEATABLE READ` 唯讀交易內讀出。提交或重設夾在中間時，回應要嘛是提交前的完整一頁（轉換在快照時仍是 `staging`），要嘛是錯誤，不會回新 epoch 的資料或空頁。
- 回傳 `seq > after` 的來源記錄，依 `seq` 遞增排序。`after` 預設 0；`limit` 預設 500，最大 500。
- `pending=true`（預設）時只回傳「待處理」的記錄：沒有暫存記錄，或暫存記錄的 `source.seq` 不等於來源目前的 `seq`。
- 每筆記錄的格式與 `GET /sync/changes` 相同：`kind`、`key`、`seq`、`work`、`unitRemoteId`、`fields`、`clocks`、`deleted`、`cleared`，舊 epoch 的原樣內容，含墓碑。

```json
{ "records": [ … ], "nextAfter": 118, "hasMore": true }
```

- 這個端點**不**套用 `sync/*` 的標頭、政策與 410 檢查，也就是不會回 `e2ee_client_required`、`e2ee_setup_required` 或 `410`。它綁定一個已通過近期驗證的轉換，所以 `e2ee=required` 實例上「待設定」的帳號，也是從這裡讀出明文快照。
- 頁與頁之間不需要同一個快照。中途有其他裝置推送時，變動的記錄 `seq` 會變大，出現在後面的頁；漏掉的部分由提交時的齊全檢查（§10.3.6）擋下。

**用戶端迴圈**：

1. 從 `after=0, pending=true` 開始，逐頁讀取、轉換、上傳，直到 `hasMore=false`。
2. 提交。
3. 提交回 `transition_incomplete` 時，從 `after=0` 再跑一次。這次只會拿到變動過或缺少的記錄。
4. 中途當掉或被系統結束時，同樣從 `after=0` 重來；已暫存而且沒有過時的記錄不會再出現。

伺服器的暫存區本身就是進度，用戶端不需要持久化游標。

#### 10.3.5 上傳暫存記錄

`POST /api/v1/me/e2ee/transitions/{id}/records`（冪等：同一來源重傳就覆寫）

```json
{
  "works": [ WireWork, … ],
  "records": [
    { "source": { "kind": "library", "key": "<來源鍵>", "seq": 117 },
      "key": "<新鍵>",
      "work": "<workHash>", "unitRemoteId": "…",
      "fields": { "…": "e1.4.…" }, "clocks": { "…": "<HLC>" },
      "deleted": { "value": true, "clock": "<HLC>" },
      "cleared": "<HLC>",
      "omitFields": [ "<欄位名>" ] },
    { "source": { "kind": "unit", "key": "<來源鍵>", "seq": 98 }, "omit": true }
  ]
}
```

- 每次最多 500 筆記錄、500 筆 `works`，body 最多 4 MiB，否則回 `413 payload_too_large`。限流與 `POST /sync/push` 共用。
- 只有建立轉換的裝置能呼叫（其他一律 `404`）。轉換不是 `staging` 或已逾期時回 `409 transition_closed`。帳號的 `encryption`／`sync_epoch` 已不等於轉換的 `from`／`fromEpoch` 時回 `409 epoch_conflict`。
- 這些是整個請求的錯誤，什麼都不寫入。其餘問題逐筆回報。

**內容是完整狀態，不是增量。** `fields`、`clocks`、`deleted`、`cleared` 就是這筆記錄在新 epoch 的全部狀態。提交時伺服器原樣寫入，不經過 LWW 合併，所以 push 無法表達的 `cleared` 也能完整保留。

**新鍵、`work` 與 `unitRemoteId`**，依來源與目標模式而定：

| 來源 → 目標 | `key` | `work`／`unitRemoteId`／`works` |
|---|---|---|
| 非盲化 → 非盲化（`none`、`e2ee` 之間，含輪替） | 必須等於 `source.key` | **不可**帶。提交時沿用來源記錄的 `work_id` 與 `unit_remote_id` |
| 任何 → `e2ee_blinded` | 盲化鍵 `^b[0-9a-f]{64}$` | 不可帶（`rejected:e2ee_key`；帶了非空的頂層 `works` 時，整個請求回 `422 e2ee_key`） |
| `e2ee_blinded` → 非盲化 | 標準鍵，依 `records.md` 驗證 | 與 push 相同：`unit` 要帶 `work` 與 `unitRemoteId` 並符合 `UnitHash`；以 `workHash` 當鍵的記錄，作品描述要在這個請求或之前上傳過的 `works` 裡 |

- 上傳的作品描述先存在暫存區（`e2ee_transition_works`），**提交時**才寫入全站的 `works` 表。中止的轉換因此不會在 `works.updated_by` 留下這位使用者持有哪些作品的痕跡。
- 同一個轉換裡，兩筆暫存記錄不可有相同的 `(kind, 新鍵)`，違反時回 `rejected:key_conflict`。

**逐筆驗證**（依序；第一個失敗的就是結果，拒絕時該來源**原本**的暫存記錄保持不變）：

1. 來源 `(source.kind, source.key)` 不存在 → `source_missing`。
2. `source.seq` 不等於來源目前的 `seq` → `stale`。用戶端重新讀取來源（§10.3.4）。
3. `omit: true` → 存成省略，結果為 `omitted`。省略的記錄提交後**不存在**於新 epoch，用戶端必須先取得使用者的明確確認（見 §10.3.9）。
4. 鍵、`work`、`unitRemoteId` 依上表 → `e2ee_key`、`invalid_key`、`unknown_work`、`key_conflict`。
5. 結構：`fields` 與 `clocks` 的鍵相同、欄位名稱合法、時鐘是格式正確的字串（`null`、數字等其他型別一律 `invalid_clock`）、`deleted.value` 存在 → `invalid_record`、`missing_clock`、`invalid_clock`。結果的順序與請求一致，被拒絕的結果回顯 `kind` 與來源鍵（`sourceKey`）。
6. 值：
   - 目標是加密模式時，每個值都必須是 **`epoch = fromEpoch + 1`** 的信封 → `e2ee_plaintext`、`e2ee_epoch`（判定規則同 §9）。
   - 目標是 `none` 時，值可以是任何合法 JSON，不檢查信封；看起來像信封的字串也照收。
7. **中繼資料必須與來源一致**（伺服器看得到明文的時鐘與刪除暫存器，用它們確認這是同一份狀態的忠實轉寫）→ `metadata_mismatch`：
   - `deleted` 與 `cleared` 逐字相同（包括都不存在）。
   - 撇開 `ident` 不看：暫存的欄位名稱集合 ∪ `omitFields` 等於來源的欄位名稱集合，`omitFields` 與暫存欄位沒有交集，每個暫存欄位的時鐘與來源逐字相同。
8. `ident`（§4.1）：
   - 目標是 `e2ee_blinded`、記錄是有效的（`deleted` 不是 `true`）而沒有 `ident` → `e2ee_key`。
   - `ident` 的時鐘有兩種合法值：來源本來就是盲化時，可以沿用來源 `ident` 的時鐘；否則必須是新的 HLC，**大於** `cleared`（否則合併規則第 5 步會清掉它），也不超過「伺服器現在時間 + 5 分鐘」（`clock_skew`）。
   - 目標不是盲化時，暫存記錄不可有 `ident` 欄位（`invalid_record`）。
   - 非盲化的來源若剛好有一個名為 `ident` 的一般欄位，轉入盲化時這筆回 `e2ee_key`，只能把該欄列入 `omitFields`。
9. 大小與欄數，依**目標**模式（§4.2，以伺服器算法）→ `too_large`：
   - 加密：`fields` ≤ 131072 bytes，欄數 ≤ 64（不計 `ident`）。
   - `none`：≤ 16384 bytes，欄數 ≤ 64。

只有第 7 步沒有在一般 push 裡出現：伺服器以此確認用戶端沒有遺失或捏造欄位、刪除與清除時鐘。

伺服器無法驗證密文的內容，這一點與 push 相同。用戶端寫錯只會傷到自己的資料，測試要涵蓋（ADR §11.8）。

**配額**：

- 每個轉換的暫存位元組總和（`fields` 與 `clocks` 的編碼大小）最多 `SHINSOU_E2EE_STAGING_MAX_BYTES`，預設 1 GiB。超過時整個請求回 `413 staging_quota`，錯誤內容附 `stagedBytes`、`maxStagedBytes`。
- 筆數由一一對應自然限制在來源記錄數以內，不另設上限，也不受 `record_quota` 影響。
- **大小以 jsonb 儲存後的表示為準**：每個欄位值裡的數字（任何深度，字串內的不算）都先正規化成 PostgreSQL numeric 的輸出（無指數、保留顯示小數位數 `max(0, 小數位數 − 指數)`、無前導零、零沒有負號）再量測，所以 `1.0e1` 與 `10`、`1e2` 與 `100` 在單筆 16 KiB／128 KiB 上限、暫存 `too_large` 與 `stagedBytes` 得到完全相同的結果，不受寫法影響（量測結果即 §4.2 的緊湊 JSON 編碼）。**請求中的重複成員**（推送與暫存上傳）：記錄物件、`work`、`deleted`、`source`，以及 `fields` 與 `clocks` 的成員名稱，只要有重複（名稱比對與 Go `encoding/json` 相同：先完全相同，否則不分大小寫，所以 `key` 與 `Key` 是同一個成員），該筆記錄回 `rejected:invalid_record`（只影響那一筆）；型別錯誤同樣只讓那一筆是 `invalid_record`，不是整個請求 `400`。**欄位值**內部（任意 JSON）的重複成員維持下面的規則（取最後一個）。**單一編碼**：欄位值先逐數字驗證，再以保留數字文字的結構重新編碼（重複的成員名稱取最後一個、空白移除、`fields` 為空算 `{}`、字串跳脫依 Go `encoding/json`），檢查、寫入資料庫的值與 `stagedBytes` 計費都用這同一份結果；驗證邊走邊累計**緊湊表示**的長度（空白不計），超過 128 KiB 預算就立即拒絕；字串在複製之前先檢查剩餘預算，不會為了拒絕而先建出完整的展開內容或整段字串。**掃描工作量上限**：單一欄位值的原始文字超過 1 MiB（`lww.MaxValueInput`），不論緊湊後多大都拒絕（push：`rejected:invalid_record`，暫存：`rejected:too_large`）。**push 的欄位值（以及一般 push 的檢查、合併、寫入與回應）一律使用驗證後的正規化值**，不再使用請求的原始位元組；欄位值不是合法 UTF-8 時該筆 `rejected:invalid_record`，不影響同批的其他筆。**每個**數字（不只帶指數的）正規化後都不得超過 400 個字元（涵蓋所有 IEEE 雙精度，`1e308`、`1e-324`；401 位的整數或過長的小數同樣無效）；指數的絕對值不得超過 1000（零值也一樣，`0e999999` 無效，`-0e-398` 正好 400 字元有效）。單筆大小限制（§4.2、`too_large`）、暫存總量配額與一般 push 的大小檢查都把展開後的長度計入；展開後超過 400 個字元（涵蓋所有 IEEE 雙精度，`1e308`、`1e-324`）或指數不合理的數字，一律視為無效（暫存上傳回 `rejected:invalid_record`，push 回 `rejected:invalid_record`），不進資料庫。
- **暫存的作品描述也計入配額**：每個描述的編碼大小加進 `stagedBytes`（同一個 hash 覆寫時只算差額），超過同樣回 `413 staging_quota`。一個請求同時新增記錄與縮小（覆寫）描述時，先把兩者的差額加總，依整批請求結束後的總量判斷，不會因為記錄先超過就誤擋；不增加用量的請求不會因大小被拒。每個轉換最多暫存 100000 個作品描述，超過回 `413 staging_quota`（整個請求不寫入）。提交只載入被新記錄引用的描述；中止、過期與清理分批刪除。
- **session 重查**：上傳在取得轉換鎖之前，先對呼叫者的裝置列取 `FOR SHARE`，並在鎖內確認 `session_id` 仍是 token 的 `sid`、裝置未撤銷、帳號為啟用中（否則 `401`）。裝置列的共用鎖讓撤銷或重新登入等到這個交易結束才生效。開始與提交本來就走 `LockCaller`（§10.3.10）。

**回應** `200`：

```json
{ "results": [ { "kind": "library", "sourceKey": "<來源鍵>", "result": "staged" | "omitted" | "stale" | "source_missing" | "rejected:<代碼>" } ],
  "progress": { …同 §10.3.2… } }
```

`results` 與請求的 `records` 順序一致。每次有任何一筆成功（`staged` 或 `omitted`），伺服器就依 §10.3.2 更新 `expiresAt`。

#### 10.3.6 提交

`POST /api/v1/me/e2ee/transitions/{id}/commit`

```json
{ "omitted": 2, "omittedFields": 0 }
```

- `omitted`、`omittedFields` 是用戶端讓使用者確認過的省略筆數與省略欄位數，必須等於暫存區的實際數字，否則回 `409 omitted_mismatch`（附實際數字）。這樣可以確保使用者看到的就是即將遺失的量。
- 只有建立轉換的裝置能呼叫（其他一律 `404`）。
- 不要求近期驗證：開始時已驗證過，而且提交不會遺失資料（齊全檢查保證）。

**檢查順序**（第 3 步起都在同一個交易內，依 §10.3.10 的鎖序）：

1. 請求格式（`422 validation_failed`）。
2. `users FOR UPDATE`，然後鎖轉換列 `FOR UPDATE`。
3. 轉換已是 `committed` → 回 `200` 與保存的 `result`（**冪等**，先於其他檢查）。
4. `aborted`／`expired`，或 `staging` 但已超過 `expiresAt`（以取得轉換鎖之後的時間判定）→ `409 transition_closed`，附 `state`；後者回報為 `expired`，實際狀態由 jobs 更新。政策（第 6 步）從資料庫讀取，在政策的共用 advisory lock 之下（§10.3.10），所以管理員的政策變更與提交不會交錯。
5. 帳號的 `encryption`／`sync_epoch` 不等於轉換的 `from`／`fromEpoch` → `409 epoch_conflict`。這只是防禦：重設與帳號刪除都會刪掉轉換，所以正常情況到不了這裡。
6. 政策（`403 e2ee_policy`）：開始之後實例政策可能已經改變，提交時重新檢查。
7. **齊全**，否則 `409 transition_incomplete`：
   - `missing`：沒有暫存記錄的來源記錄數。
   - `stale`：暫存記錄的 `source.seq` 不等於來源目前 `seq` 的筆數。
   - 暫存記錄的來源已不存在（`orphaned`）時直接丟棄，不算錯。這不應該發生：轉換期間墓碑清理會略過這位使用者，見 §10.3.10。
   ```json
   { "error": { "code": "transition_incomplete", "message": "…", "missing": 3, "stale": 15, "seq": 1209,
                "sample": [ { "kind": "library", "key": "<來源鍵>", "seq": 1201 } ] } }
   ```
   `sample` 最多 100 筆，只用於記錄與除錯；用戶端照 §10.3.4 的迴圈處理即可。
8. 省略數（`409 omitted_mismatch`）。
9. keyring 草稿以 `fromEpoch + 1` 重新驗證（`422 invalid_keyring`）。開始之後 Passkey 可能被刪，但刪除 Passkey 時已同步移除草稿裡對應的 `prf` wrap（§10.3.10），所以正常情況會通過。

**套用**（同一個交易）：

1. 記下 `S = users.sync_seq`。
2. 從暫存記錄（`omit = false`）與對應的來源記錄組出新記錄：
   - 新的 `key`、`fields`、`clocks`、`deleted`、`cleared` 取自暫存記錄。
   - `work_id`、`unit_remote_id`：
     - 非盲化 → 非盲化：沿用來源。
     - 盲化 → 非盲化：用暫存的作品描述，以 push 相同的 `upsertWork` 寫入 `works` 後取得。
     - → 盲化：`null`。
   - `updated_at` 沿用來源，墓碑的 90 天清理期限因此不重算。
   - `seq = S + row_number() over (order by source_seq)`，保持原本的相對順序。
   - 實作上先寫入暫存的工作表（temp table），再刪舊、插新，不依賴同一個敘述內刪除與插入的順序。
3. 刪除該使用者所有的 `sync_records`，再插入新記錄。
4. 刪除該使用者的 `sync_batches`（舊 epoch 的批次回應不再有效）與 `e2ee_handoffs`（帶的是舊 epoch 的金鑰）。目標不是 `e2ee_blinded` 時，也刪除 `work_disclosures`。
5. 更新 `users`：
   - `encryption = to`、`sync_epoch = fromEpoch + 1`
   - `sync_seq = S + max(n, 1)`，`n` 是新記錄數
   - `sync_floor_seq = S + 1`
   - 所有 `since ≤ S` 的游標都小於 floor，其他裝置的 `changes` 與 `push` 因此收不到舊資料：不帶 `Shinsou-E2EE-Epoch`、或帶了舊狀態的請求先收到適用的 `409`（`e2ee_state_mismatch` 等，見 §9），狀態相符卻游標過舊的才是 `410 resync_required`（§10.5）。`since = 0` 的完整拉取照常可用。
6. `to = none` 時刪除 `user_keyrings`；否則把正規化後的草稿寫入（`version + 1`）。
7. 轉換列改為 `committed`，寫入 `result`、`closedAt`，並刪除它的暫存記錄與暫存作品描述。
8. 稽核紀錄 `e2ee.transition`：`from`、`to`、`fromEpoch`、`epoch`、`records`、`omitted`、`omittedFields`。

交易提交後發出通知：`{"seq": <新的 sync_seq>}` 與 `{"event":"e2ee_transition","epoch":n,"reset":false}`（重設送 `"reset":true`，見 §10.4）。

成功回 `200`：

```json
{ "encryption": "e2ee_blinded", "epoch": 4, "keyringVersion": 7, "seq": 1325, "lastResetEpoch": 0 }
```

**裝置身分與續傳**：轉換屬於建立它的裝置（`devices.id`）。App 以 `installationId` 加 `installationSecret` 重新登入時沿用同一個裝置（`passkey.md` §15），所以暫存的轉換可以在重新登入之後繼續上傳與提交；沒有帶密鑰、密鑰不符時會得到新裝置，原轉換留在舊裝置名下，要先中止（任何裝置都能中止，§10.3.7）才能開始新的。**裝置被使用者刪除、登出或被撤銷時，它名下 `staging` 的轉換在同一個交易內被中止**（`aborted`，暫存資料刪除，釋放帳號唯一的 staging 名額），因為只有建立它的裝置能續傳或提交；被撤銷的裝置之後以相同的安裝身分登入，得到新的裝置，不會取回舊轉換。

**其他裝置在暫存期間的 push**：照常接受，寫在舊 epoch，不另外擋。被推送的記錄 `seq` 改變，它的暫存記錄因此過時，提交時以 `transition_incomplete` 回報，用戶端只需重新暫存那幾筆（**增量補傳**）。

- 提交本身在使用者列鎖之內，和 push 串行化：提交之前的 push 一定先被齊全檢查看到，提交之後的 push 依上面的順序收到 `409 e2ee_state_mismatch`（帶舊狀態或沒帶標頭），或（狀態相符卻游標過舊時）`410`。
- 用戶端重試提交的次數要有上限（建議 5 次）。持續有其他裝置大量推送時，向使用者回報，不無限迴圈。

#### 10.3.7 查詢與中止

- `GET /api/v1/me/e2ee/transitions/{id}` → `200` 轉換物件；找不到回 `404`。同一使用者的任何裝置都能查詢，別的使用者的 `id` 一律 `404`。
- `DELETE /api/v1/me/e2ee/transitions/{id}` → `204`：
  - 同一使用者的任何裝置都能中止，不需近期驗證，讓卡住的轉換可以從別的裝置解除。中止不會遺失資料。
  - 交易依 §10.3.10 的鎖序：`users FOR UPDATE` → 轉換列。
  - `staging` 改為 `aborted`、刪除暫存資料，寫稽核紀錄 `e2ee.transition_abort`，發出 `{"event":"e2ee_transition_closed"}`。
  - 已經是 `aborted`／`expired` 時回 `204`（冪等）；已 `committed` 時回 `409 transition_closed`，附 `state`。
  - 對**已逾期但仍是 `staging`** 的列（取得鎖之後判定），終態是 `expired`（與 `GET` 報告的一致，稽核紀錄為 `e2ee.transition_expire`），不是 `aborted`；及時的中止才是 `aborted`。

#### 10.3.8 回應遺失時確認結果

用戶端在開始之前已存下 `(id, toEpoch, 新 AMK)`。任何一步的回應遺失（網路中斷、逾時、5xx、程式被結束）時，依序判斷：

1. `GET /me/e2ee/transitions/{id}`：
   - `committed` → 採用新 AMK，以 `result` 為準。
   - `aborted`／`expired` → 丟棄新 AMK。
   - `staging` → 繼續上傳或重送提交；提交是冪等的。
2. 查詢回 `404`（從未建立、已過 30 天保存期，或已被重設刪除）時，用 `GET /me/e2ee` 判斷：
   - `epoch == toEpoch`，而且 keyring 的 `check` 等於用新 AMK 算出的值（§5.1）→ 已提交，採用。
   - 其餘情況 → 丟棄。
   - 剛送出開始就遺失回應、伺服器實際上沒建立的情況，也走到這裡；用戶端可以用同一個 `id` 重新開始（需近期驗證）。
3. 只有連 `GET` 都失敗時，結果才算不明：同步暫停，下次再判斷。

這取代了舊設計的「候選金鑰＋重送轉換請求」狀態機：每一步都有可查詢的終態，用戶端不需要靠 epoch 猜測，也不會重送具破壞性的請求。

#### 10.3.9 墓碑、解不開的記錄與省略

- **墓碑一併遷移**：`deleted`、`cleared` 與 `updated_at` 原樣保留。來源只來自伺服器現有的舊 epoch 資料，不來自用戶端的本機表，所以伺服器已清理（GC）的墓碑不會被重新上傳而復活。
- **解不開的記錄**（舊 epoch 的信封解密失敗、盲化記錄的 `ident` 解不開）：用戶端預設**中止**，什麼都不提交，並告訴使用者有幾筆。使用者明確同意後，才可以改用省略：
  - 解不開的欄位列入 `omitFields`。
  - `ident` 解不開的盲化記錄整筆 `omit`。這些資料本來就沒有任何裝置讀得到，省略不會讓任何人失去可讀的內容。
- **超過目標模式上限的記錄**（例如轉回 `none` 時，明文超過 16 KiB）：同樣先回報，由使用者選擇省略或放棄轉換。
- **沒有 `ident` 的盲化墓碑**（§4.1 允許墓碑不帶 `ident`）：用戶端若無法從本機已知的鍵對應找回它的標準鍵，就無法算出新鍵，可以直接 `omit`，不需要使用者確認，因為效果等同提早清理墓碑（`sync-semantics.md` §7）。
  - 省略的數量照樣計入 `omitted`，並在完成畫面告知使用者。
  - 用戶端推送盲化刪除時，**應該**一併送出新的 `ident`（時鐘晚於刪除），讓之後的轉換可以對應。

#### 10.3.10 交易、鎖序與背景工作

所有交易遵守 `passkey.md` §13 的統一鎖序。只取其中幾項的交易，也維持相同的先後次序：

```
users (FOR UPDATE) → e2ee_transitions → e2ee_transition_records / e2ee_transition_works
  → sync_records → sync_batches → e2ee_handoffs → work_disclosures → works → user_keyrings → audit_log
```

| 操作 | 取得的鎖 |
|---|---|
| 開始、提交、重設 | 政策 advisory lock（共用）→ `users FOR UPDATE` → `devices FOR SHARE`（`LockCaller`）→ 轉換列 `FOR UPDATE` → … |
| 中止 | `users FOR UPDATE` → `devices FOR SHARE`（`LockCaller`）→ 轉換列 `FOR UPDATE` → … |
| 上傳暫存記錄 | **不鎖 `users`**：先對呼叫者的裝置列取 `FOR SHARE`（`LockCallerDevice`，鎖序是 `devices` 先於轉換列），再鎖轉換列 `FOR UPDATE`（串行化同一轉換的上傳與提交、中止），讀取來源記錄不加鎖。它不會在持有轉換列之後再要求 `users` 或 `devices`，所以不會和其他交易形成環 |
| 讀取來源 | `REPEATABLE READ` 唯讀交易，不加鎖 |
| 管理員更新 E2EE 政策（`PATCH /admin/settings`） | 政策 advisory lock（獨佔，在既有的 Passkey advisory lock 之後取得）。開始、提交、重設用共用模式，所以政策變更等進行中的它們完成，之後開始的則看到新政策 |
| 讀取來源 | 不加鎖 |
| 刪除 Passkey 的掛鉤（`PasskeyRemoved`） | 在已持有 `users FOR UPDATE` 的交易內執行：除了 `user_keyrings`，也從該使用者 `staging` 轉換的 keyring 草稿移除對應的 `prf` wrap。草稿仍至少有一筆 `recovery`，所以保持合法 |
| 帳號刪除、裝置刪除 | 經由外鍵 `on delete cascade` 刪除轉換與暫存資料 |

**背景工作（jobs）**：

- **逾期**：`staging` 且 `expires_at < now()` 的轉換，先鎖 `users` 再以 `FOR UPDATE SKIP LOCKED` 鎖轉換列、改為 `expired`（鎖序與其他交易一致），再分批刪除暫存資料（記錄與作品描述都分批），每批一個交易，避免單一大交易。清除 30 天前的終態列也分批、以 `pk` 順序鎖定父列（`FOR UPDATE SKIP LOCKED`）；重設在刪除前以 `ORDER BY pk FOR UPDATE` 鎖住該使用者的所有轉換列。所有刪除父列（含級聯刪子列）的交易因此用同一個順序，不會互相死鎖。每批以轉換的內部主鍵 `pk`（不重複使用）定址，並在交易內鎖定父列、確認它仍是這個已逾期的轉換才刪子列，所以不會刪到別的轉換的資料。
- **清除**：`closed_at` 超過 30 天的終態轉換列。
- **墓碑清理**（`sync-semantics.md` §7）**略過**有 `staging` 轉換的使用者，讓暫存期間的來源集合只會因 push 而改變，不會因清理而縮小，`sync_floor_seq` 也不變。

#### 10.3.11 錯誤碼一覽

| 狀態碼 | 錯誤碼 | 端點 | 情況 |
|---|---|---|---|
| `403` | `reauth_required` | 開始（新建） | 5 分鐘內沒有 reauth |
| `403` | `e2ee_policy` | 開始、提交 | 實例政策不允許 |
| `404` | `not_found` | 來源、上傳、提交（非建立者）；查詢、中止（不存在） | |
| `409` | `epoch_conflict` | 開始、上傳、提交 | 帳號狀態已不是轉換的起點；附 `epoch` |
| `409` | `e2ee_not_enabled` | 開始 | `none → none` |
| `409` | `transition_in_progress` | 開始 | 已有 `staging` 轉換；附 `transition` 摘要 |
| `409` | `transition_id_conflict` | 開始 | 同一帳號內同一個 `id`、不同內容（別的帳號用同一個 `id` 不算） |
| `400` | `bad_request` | 全部 | body 不是合法 JSON，或第一個值之後還有任何資料（尾端資料一律拒絕；解碼必須讀到 EOF） |
| `413` | `payload_too_large` | 開始、提交、重設 | body 過大（開始的 keyring 32 KiB、提交與重設 64 KiB） |
| `409` | `epoch_conflict` | 重設 | `fromEpoch` 不是目前的 epoch（且不是剛完成的那次重設的重送）；附 `epoch` |
| `409` | `transition_closed` | 來源、上傳、提交、中止 | 轉換已結束或逾期；附 `state` |
| `409` | `transition_incomplete` | 提交 | 不齊全；附 `missing`、`stale`、`seq`、`sample` |
| `409` | `omitted_mismatch` | 提交 | 確認的省略數不符；附實際的 `omitted`、`omittedFields` |
| `413` | `payload_too_large` | 上傳 | 超過 500 筆或 4 MiB |
| `413` | `staging_quota` | 上傳 | 超過暫存位元組上限 |
| `422` | `validation_failed` | 全部 | 請求格式 |
| `422` | `invalid_keyring` | 開始、提交 | keyring 草稿不合 §5.3 |
| `422` | `e2ee_key` | 上傳 | 目標是盲化卻帶了非空的 `works` |

逐筆結果（§10.3.5）：

- 沿用 push 的代碼：`invalid_record`、`missing_clock`、`invalid_clock`、`clock_skew`、`invalid_key`、`unknown_work`、`e2ee_plaintext`、`e2ee_epoch`、`e2ee_key`。
- 新增：`stale`、`source_missing`、`metadata_mismatch`、`key_conflict`、`too_large`。

#### 10.3.12 資料表（`migrations/00013_e2ee_staged_transition.sql`）

```sql
-- +goose Up
-- 最近一次重設之後的 epoch 與 sync_seq；從未重設為 0（§10.4）。
alter table users add column last_reset_epoch int not null default 0 check (last_reset_epoch >= 0);
alter table users add column last_reset_seq bigint not null default 0;

create table e2ee_transitions (
    pk              uuid primary key default gen_random_uuid(),  -- 內部主鍵，子表引用它
    id              uuid not null,                          -- 用戶端產生；對外識別是 (user_id, id)
    user_id         uuid not null references users(id) on delete cascade,
    device_id       uuid not null references devices(id) on delete cascade,  -- 建立者；只有它能讀來源、上傳、提交
    request_hash    bytea not null,                         -- 開始請求（裝置、to、fromEpoch、正規化草稿）的 SHA-256，重送比對用
    state           text not null check (state in ('staging', 'committed', 'aborted', 'expired')),
    from_mode       text not null check (from_mode in ('none', 'e2ee', 'e2ee_blinded')),
    to_mode         text not null check (to_mode in ('none', 'e2ee', 'e2ee_blinded')),
    from_epoch      int not null check (from_epoch >= 0),
    keyring         jsonb,                                  -- 正規化後的草稿（epoch = from_epoch + 1）；to_mode = 'none' 時為 null
    staged_count    int not null default 0,                 -- omit = false 的暫存記錄數
    omitted_count   int not null default 0,
    omitted_fields  int not null default 0,
    staged_bytes    bigint not null default 0,
    result          jsonb,                                  -- committed：{encryption, epoch, keyringVersion, seq}
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now(),
    expires_at      timestamptz not null,
    closed_at       timestamptz,
    check ((to_mode = 'none') = (keyring is null)),
    check ((state = 'staging') = (closed_at is null)),
    check ((state = 'committed') = (result is not null)),
    unique (user_id, id)
);
-- 每位使用者同時最多一個進行中的轉換。
create unique index e2ee_transitions_one_staging on e2ee_transitions (user_id) where state = 'staging';
create index e2ee_transitions_expires_idx on e2ee_transitions (expires_at) where state = 'staging';
create index e2ee_transitions_closed_idx on e2ee_transitions (closed_at) where state <> 'staging';
create index e2ee_transitions_user_idx on e2ee_transitions (user_id);
create index e2ee_transitions_device_idx on e2ee_transitions (device_id);

create table e2ee_transition_records (
    transition_pk   uuid not null references e2ee_transitions(pk) on delete cascade,
    source_kind     text not null check (source_kind in
                        ('library', 'unit', 'progress', 'history', 'category', 'repository', 'setting', 'package')),
    source_key      text not null,
    source_seq      bigint not null,
    omit            boolean not null default false,
    key             text,                                   -- 新鍵；omit 時為 null
    work_hash       text,                                   -- 只有盲化 → 非盲化才有
    unit_remote_id  text,                                   -- 同上
    fields          jsonb,
    clocks          jsonb,
    deleted         jsonb,
    cleared         text,
    omitted_fields  text[] not null default '{}',
    bytes           int not null default 0,
    staged_at       timestamptz not null default now(),
    primary key (transition_pk, source_kind, source_key),
    check (omit = (key is null)),
    check (omit or (fields is not null and clocks is not null))
);
-- 新鍵不重複（rejected:key_conflict）。
create unique index e2ee_transition_records_key on e2ee_transition_records (transition_pk, source_kind, key) where not omit;

-- 盲化 → 非盲化時上傳的作品描述；提交時才寫入全站的 works。
create table e2ee_transition_works (
    transition_pk   uuid not null references e2ee_transitions(pk) on delete cascade,
    hash            text not null check (hash ~ '^[0-9a-f]{64}$'),
    descriptor      jsonb not null,
    bytes           int not null default 0,                 -- 描述編碼大小，計入 staged_bytes
    primary key (transition_pk, hash)
);

-- +goose Down
drop table e2ee_transition_works;
drop table e2ee_transition_records;
drop table e2ee_transitions;
alter table users drop column last_reset_seq;
alter table users drop column last_reset_epoch;
```

- `source_kind` 的清單必須與 `sync_records.kind` 的檢查一致（`00005_package_kind.sql` 加入了 `package`）。實作時從現行的約束複製，不另外維護。
- 暫存資料是暫時性的，降版時直接捨棄：進行中的轉換消失，舊資料本來就沒動過。
- 待處理（`pending`）與齊全檢查的查詢走 `sync_records` 的主鍵 `(user_id, kind, key)`，以及 `e2ee_transition_records` 的主鍵 `(transition_pk, source_kind, source_key)`。來源的 `seq > after` 分頁走 `sync_records_seq_key (user_id, seq)`。

### 10.4 重設

`POST /api/v1/me/e2ee/reset`（需近期驗證；已完成的那次重設的重送除外，見下）

- 請求：`{ "confirm": "DELETE-SYNC-DATA", "fromEpoch": n }`，兩者都必填（缺少回 `422 validation_failed`）。`fromEpoch` 是用戶端所相信的帳號目前 epoch。
- 用於遺失所有金鑰：直接丟棄伺服器上的同步資料，**不經過暫存**。沒有金鑰就讀不出舊資料，也就沒有東西可以暫存。
- 不檢查 `mode=required`。在 `required` 實例上，重設後帳號會停在「待設定」，`sync/*` 回 `409 e2ee_setup_required`；之後用 §10.3 從空的來源開始設定即可。
- 交易（先取政策的共用 advisory lock，再 `users FOR UPDATE`，鎖序見 §10.3.10）：
  1. 目前 epoch 不等於 `fromEpoch` → `409 epoch_conflict`（附 `epoch`），**什麼都不刪**；例外是下面的重送。
  2. 刪除該使用者**所有**的轉換（含 `staging` 的轉換與它的暫存資料，以及已結束的轉換列）。進行中的轉換之後的來源、上傳、提交與查詢都回 `404`，它的用戶端依 §10.3.8 判斷後丟棄新 AMK。
  3. 刪除 `sync_records`、`sync_batches`、`e2ee_handoffs`、`work_disclosures`、`user_keyrings`。
  4. `encryption = none`、`sync_epoch + 1`、`sync_seq + 1`，`sync_floor_seq = sync_seq`（加一之後的值），並記下 `last_reset_epoch = 新的 sync_epoch`、`last_reset_seq = 新的 sync_seq`。
  5. 稽核紀錄 `e2ee.reset`。交易提交後發出 `{"seq":n}` 與 `{"event":"e2ee_transition","epoch":n,"reset":true}`。
- **判斷順序**（取得呼叫者鎖之後，在同一個交易內）：保存結果的重送（`200`）→ epoch 衝突（`409`）→ 只有真的要刪除的新重設才檢查近期驗證（`403 reauth_required`）。所以首次呼叫的 reauth 過期後，重送或過時的重送得到 `200` 或 `409`，不是 `403`。
- **重送**（回應遺失後）：以保存的結果判斷。目前帳號在 `none`、`sync_epoch == fromEpoch + 1` 而且 `last_reset_epoch == sync_epoch` 時，表示那次重設剛完成、此後沒有任何轉換或另一次重設改變過 epoch，回 `200` 與保存的結果（`seq` 為 `last_reset_seq`），**不刪任何東西、不要求近期驗證**。其餘一律 `409 epoch_conflict`。因此「首次重設成功但回應遺失 → 別台裝置重新設定並上傳資料 → 原裝置重送」的重送得到 `409`，新資料不會被刪。選擇這個最保守的判斷：只要 epoch 動過，就不再把它當成重送。
- 回應：`200 { "encryption": "none", "epoch": n, "keyringVersion": 0, "seq": s, "lastResetEpoch": n }`。
- **`lastResetEpoch`**（從未重設為 `0`）持久保存，出現在 `GET /me/e2ee`（§10.1）、重設與提交的回應、`410 resync_required` 的錯誤內容（§10.5）；串流事件 `e2ee_transition` 只帶 `epoch` 與 `"reset": true|false`（不帶 `lastResetEpoch`，收到後回讀 `GET /me/e2ee`）。任何裝置用 `lastResetEpoch > 自己上次同步的 epoch` 判斷中間發生過重設，即使它離線期間跳過了多個 epoch，或重啟後只剩下舊的本機狀態。

### 10.5 `410` 與 epoch

`changes` 與 `push` 回 `410 resync_required` 時，錯誤內容都加上 `"epoch": n`：

```json
{ "error": { "code": "resync_required", "message": "…", "epoch": 3, "lastResetEpoch": 2 } }
```

`lastResetEpoch` 是帳號最近一次重設之後的 epoch（從未重設為 `0`，§10.4）。用戶端比對它與本機上次同步的 epoch：`lastResetEpoch` 大於本機的 epoch，表示中間發生過重設，伺服器資料已被丟棄，不是忠實轉寫。

**檢查順序（用戶端收到 410 時，與 `sync-semantics.md` §7 第 0 步一致）：**

1. 比對 `lastResetEpoch`：大於本機上次同步的 epoch，表示中間發生過重設（資料已丟棄，不是忠實轉寫）：回讀 `GET /me/e2ee`，依重設後的狀態重新決定，**不要**拉取後對帳刪除本機記錄。
2. 否則比對 `epoch` 與本機相信的 epoch；不同就不要用舊金鑰做完整同步，而是：

1. 重新讀取 `GET /me/e2ee`。
2. 本機沒有這個 epoch 的 AMK 時，進入 Locked（不做完整同步、不顯示空書庫）。

3. `lastResetEpoch` 沒有超過本機的 epoch 且 `epoch` 相同的 410（例如墓碑被清除、游標太舊）才用 `since=0` 做完整拉取，並依 `sync-semantics.md` §7 對帳。

**舊狀態不一定回 410**：帶著舊狀態的請求會先遇到適用的 409。`epoch > 0` 的帳號 push 沒帶 `Shinsou-E2EE-Epoch` 回 `409 e2ee_state_mismatch`；帶了但狀態不同也是 `409 e2ee_state_mismatch`；待設定帳號是 `409 e2ee_setup_required`。只有狀態檢查都通過、游標又低於 floor 才是 `410`。

**epoch 改變之後的本機處理**（包含發起轉換的裝置自己在提交成功之後）：

- 轉換是舊資料的忠實轉寫（§10.3.5 第 7 步），新 epoch 的伺服器內容和舊 epoch 相同。用戶端因此只要忘掉遠端鍵與游標，用新金鑰從 `since=0` 完整拉取，再依 `sync-semantics.md` §7 對帳：
  - 本機有、伺服器沒有、而且上次成功同步後未曾修改的記錄，視為已刪除。
  - 本機修改照常推送。
- **不可**把所有本機記錄標為髒、重新推送。那會把伺服器已清理的墓碑重新寫回去（復活），也是舊設計回填的問題。

### 10.6 裝置轉移信箱

1. **新裝置建立請求**：`POST /api/v1/me/e2ee/handoffs { "publicKey": "<b64u 32>" }` → `201 { "id", "sas", "expiresAt" }`。
   - 有效期 10 分鐘，每位使用者同時最多 3 筆（第 4 筆回 `409 handoff_limit`）；`encryption = none` 的帳號回 `409 e2ee_not_enabled`。
   - 時間欄位（`expiresAt`、`createdAt`）一律是 Unix 毫秒。
   - 伺服器回傳的 `sas` 只供 UI 預覽，用戶端必須自行重算。
   - 請求綁定建立它的**裝置**（`e2ee_handoffs.device_id`，裝置被刪除時請求一併刪除）。
2. **舊裝置列出待處理請求**：`GET /api/v1/me/e2ee/handoffs`（同帳號**其他**裝置；建立者自己看不到自己的請求）→ `{ "handoffs": [{ "id", "publicKey", "deviceName", "createdAt", "expiresAt" }] }`。
3. **舊裝置交付**：`POST /api/v1/me/e2ee/handoffs/{id}/deliver { "sealed": "<b64u>" }` → `204`。只能由同帳號**其他**裝置交付（建立者自己交付回 `404 not_found`）；只能交付一次（第二次回 `409 handoff_delivered`）；`sealed` 解碼後必須是 49 到 1024 bytes；找不到或已過期回 `404 not_found`。
4. **新裝置輪詢**：`GET /api/v1/me/e2ee/handoffs/{id}` → `{ "status": "pending" | "delivered" | "expired", "sealed"?: "…" }`。**只有建立請求的那個裝置**能輪詢並取走；同帳號的其他工作階段輪詢（不論交付前後）只會得到 `{ "status": "expired" }`，也不會刪除請求，因此無法藉由搶先輪詢來阻斷交接。取得 `sealed` 後伺服器立即刪除這筆請求。找不到（含別人的 id、別的裝置的請求、已取走）或已過期一律回 `{ "status": "expired" }`，不洩漏請求是否存在。過期的請求由 jobs 清除。

新裝置建立請求時，伺服器透過 stream（WebSocket 與 SSE）推送 `{ "event": "e2ee_handoff" }`；舊裝置也可以自行輪詢。事件是完整的 JSON 物件，與 `{"seq":n}` 訊息並存，不認得的事件要忽略。

### 10.7 主動揭露（`e2ee_blinded`，且 `social=disclose`）

| 端點 | 請求 | 回應 |
|---|---|---|
| `POST /api/v1/works/disclose` | `{ "work": WireWork }` | `200 { "hash" }`；同時寫入 `works` 與 `work_disclosures` |
| `GET /api/v1/me/disclosures` | — | `{ "disclosures": [{ "work": WireWork, "disclosedAt" }] }` |
| `DELETE /api/v1/me/disclosures/{hash}` | — | `204` |

- 帳號模式不符時（三個端點都一樣）回 `409 e2ee_not_blinded`；`social=disabled` 時，`POST /works/disclose` 回 `403 e2ee_social_disabled`；`GET` 與 `DELETE`（撤回）不受影響，讓使用者隨時能收回揭露。`POST /works/disclose` 套用與其他社群寫入端點相同的限流。
- 撤回揭露後，盲化帳號不能再編輯那部作品的既有評論（`422 unknown_work`），評論本身保留。離開 `e2ee_blinded` 時揭露紀錄一併刪除。
- 分享與評論的權限檢查改為：有明文的 `library` 記錄（`none`、`e2ee`）**或**有揭露紀錄（`e2ee_blinded`）。
- 盲化帳號在 `social=disabled` 時，所有分享與評論的**寫入**端點都回 `403 e2ee_social_disabled`：`POST /shares`、`DELETE /shares/{id}`、`accept`、`dismiss`、`PUT`／`DELETE /works/{hash}/review`、`helpful`、回覆（建立與刪除）、檢舉。讀取端點與追蹤、封鎖不受影響。

### 10.8 拉取回應的 `seq`

`GET /api/v1/sync/changes` 的回應多一個欄位：

```json
{ "records": [ … ], "nextSince": 118, "hasMore": false, "seq": 120 }
```

- `seq` 是使用者目前的 `users.sync_seq`，與這一頁的資料在**同一個資料庫快照**（`REPEATABLE READ` 交易）讀出，所以回應裡的記錄一定是 `seq` 以內已提交的資料。
- 伺服器在使用者列的鎖內分配 `seq` 並依序提交，所以最後一頁（`hasMore = false`）讀完時，用戶端已經看過所有 `seq ≤ 該頁 seq` 的記錄。
- 這個值只供參考（例如判斷是否已追上）。它**不再**是轉換的前置條件：舊設計的 `expectedSeq`／`409 seq_conflict` 已由提交時逐筆比對 `source.seq` 的齊全檢查（§10.3.6）取代，整體 `seq` 相等不再是必要條件。

### 10.9 其他

- **`/.well-known/shinsou`**：加上 `features.e2ee: { "mode", "blinding", "social" }`。
- **接受分享**：`POST /api/v1/shares/{id}/accept` 遇到 `encryption != none` 的帳號，或實例是 `e2ee=required` 時，伺服器**不**代寫 `library`（不寫明文記錄），只把分享標為已接受，回應帶 `"addedToLibrary": false`，由 App 自行（加密後）加入書庫；其餘情況（`encryption = none` 且實例不要求加密）由伺服器寫入（推送路徑在使用者列鎖內合併）。若同一作品有時鐘更新的墓碑，推送會輸給它，伺服器改用高於該記錄所有時鐘的 HLC（max(現有所有時鐘, 現在) + 1）重寫，直到合併成功。伺服器代寫只在**持有使用者列鎖時**重查書庫之後進行，而且**只對缺少的記錄或墓碑新增**：使用者已經有（含其他裝置在等鎖期間才新增）的活記錄不會被覆蓋，既有的 `pinned`、`categoryIds`、`archived` 都保留，此時 `addedToLibrary` 為 `false`。`"addedToLibrary"` 依**實際合併結果**回報：只有這次呼叫真的寫入並留下有效記錄時才是 `true`；作品本來就在書庫、或沒有寫入時是 `false`，`inLibrary` 反映最終狀態（回應其餘部分仍是 `Share`）。判斷在寫入的同一個交易內、鎖住使用者列之後進行，與 push、轉換的提交串行化：accept 進行到一半時帳號轉成加密，伺服器也不會寫入明文記錄。
  - 暫存期間（§10.3）伺服器代寫的記錄和一般 push 一樣會讓暫存過時，由增量補傳處理。選擇「只標記已接受、由用戶端寫入」而不是回錯誤，是因為接受這個動作本身（分享狀態）在伺服器端是合法的，只是書庫寫入必須由持有金鑰的用戶端完成。
- **網頁書庫端點**：`/api/v1/library*`、`/api/v1/categories` 遇到 `encryption != none` 時回 `409 e2ee_account`。
- **匯出**：`/api/v1/me/export` 在頂層加上 `"encryption"`、`"epoch"`、`"keyring"`。
