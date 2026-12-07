# 規格：同步語意（v1）

伺服器把每位使用者的資料存成一組**記錄**，每筆記錄由 `(kind, key)` 識別，內容是一組欄位。合併採**狀態式、欄位級 LWW**：每個欄位各自帶一個 HLC 時間戳，較新的勝出。

測試向量：[`api/vectors/lww.json`](../../api/vectors/lww.json)。伺服器與 App 的合併實作都必須通過。

## 1. HLC 時間戳

字串格式：

```
<millis>:<counter>:<deviceId>
```

| 部分 | 規則 |
|---|---|
| `millis` | 十進位，無前導零，`0` 到 `2^53 - 1` |
| `counter` | 十進位，無前導零，`0` 到 `2^31 - 1` |
| `deviceId` | `[A-Za-z0-9_-]{1,64}` |

格式必須完全符合（不可有前導零、空白或正負號），所以**兩個時間戳相等若且唯若字串相等**。

比較順序：`millis`（數值）→ `counter`（數值）→ `deviceId`（位元組順序）。由於 `deviceId` 限定 ASCII，Kotlin 的 `String.compareTo` 與 Go 的字串比較結果相同。這與 App 現有的 `HlcTimestamp` 排序一致。

`deviceId` 由伺服器在裝置登入時配發（見 OpenAPI 的 `Device.syncDeviceId`），同一帳號內不重複。

## 2. 記錄狀態

```json
{
  "fields":  { "<欄位>": <任意 JSON 值> },
  "clocks":  { "<欄位>": "<HLC>" },
  "deleted": { "value": true, "clock": "<HLC>" },
  "cleared": "<HLC>"
}
```

- `fields` 與 `clocks` 的鍵必須完全相同。
- `deleted` 是一個 LWW 暫存器，表示記錄目前是否被刪除；從未刪除過時省略。
- `cleared` 是**所有曾經出現過的刪除（`deleted.value = true`）中最大的時鐘**，從未刪除過時省略。它不會因為之後的「取消刪除」而變小。
- 欄位名稱：`^[a-z][A-Za-z0-9]{0,63}$`；一筆記錄最多 64 個欄位；`fields` 編碼後最多 16 KiB（`encryption != none` 的帳號因為信封較大，改為 128 KiB，且欄數上限不計入保留欄位 `ident`，推導見 [e2ee.md](e2ee.md) §4.2）。

## 3. 推送內容

用戶端推送的一筆記錄只包含它要寫入的部分：

```json
{
  "fields":  { "read": true },
  "clocks":  { "read": "1731200000000:0:dev-a" },
  "deleted": { "value": false, "clock": "1731200000000:0:dev-a" }
}
```

`fields`、`deleted` 都可以省略，但至少要有一項。

**回應順序與被拒絕的記錄**：`results` 的順序與請求的 `records` 完全一致（第 i 個結果對應第 i 筆記錄），被拒絕的記錄也佔一個位置。被拒絕的結果一律回顯該筆記錄的 `kind` 與 `key`（盡力從請求中讀取；讀不到或型別不對時為空字串），所以用戶端除了索引也能用 `kind`／`key` 核對。記錄物件重複成員、欄位值數字不合法、或型別錯誤，只讓那一筆回 `rejected:invalid_record`，不會讓整個請求 `400`；時鐘不是字串（含 `null`）回 `rejected:invalid_clock`。

**端對端加密帳號**（[e2ee.md](e2ee.md) §9）：請求要帶 `Shinsou-E2EE: 1`；`fields` 的每個值必須是目前 epoch 的欄位信封（否則該筆回 `rejected:e2ee_plaintext` 或 `rejected:e2ee_epoch`）；盲化帳號的鍵必須是盲化鍵、且不可帶 `works`、`work`、`unitRemoteId`（`rejected:e2ee_key`），伺服器略過 `unknown_work` 與 `UnitHash` 檢查。`deleted` 與 `cleared` 不加密，合併規則不變。

## 4. 合併規則

給定目前狀態 `S`（記錄不存在時為空）與推送 `P`：

1. **驗證**（任一失敗則整筆拒絕，`S` 不變）：
   - `P.clocks` 必須剛好涵蓋 `P.fields` 的每個欄位 → 否則 `missing_clock` / `invalid_record`。
   - 每個時鐘必須是符合第 1 節格式的字串 → 否則 `invalid_clock`（空字串、`null`、數字或其他型別的時鐘都是 `invalid_clock`）。
   - 欄位名稱與大小限制 → 否則 `invalid_record`。
   - **時鐘防護**：任何時鐘的 `millis` 大於 `伺服器現在時間 + 300000`（5 分鐘）→ `clock_skew`。
2. **刪除暫存器**：若 `P.deleted` 存在，且 `S.deleted` 不存在或 `P.deleted.clock > S.deleted.clock`，則取 `P.deleted`。
3. **清除時鐘**：若 `P.deleted.value = true`，則 `S.cleared = max(S.cleared, P.deleted.clock)`。（不論第 2 步是否採用了它。）
4. **欄位**：對 `P.fields` 中每個欄位 `f`，若 `S` 沒有 `f` 或 `P.clocks[f] > S.clocks[f]`，則取 `P` 的值與時鐘。**時鐘相等時保留 `S` 的值。**
5. **清除舊欄位**：若 `S.cleared` 存在，移除所有 `clocks[f] <= S.cleared` 的欄位。
6. 若結果與原本的 `S` 不同（任何欄位、時鐘、`deleted`、`cleared` 有變化），結果為 `applied`，伺服器配發新的 `seq`；否則為 `unchanged`，`seq` 不變。

### 性質

- **交換律、結合律、等冪**：只要所有時鐘彼此不同，任何推送順序、重送次數、分批方式都得到相同狀態。測試向量中標記 `"anyOrder": true` 的案例會以所有排列驗證。
- **時鐘相等但值不同**只會發生在用戶端錯誤（同一裝置、同一時間戳寫了兩個值）。此時伺服器保留先到的值；用戶端拉取時，以伺服器的值為準（見第 6 節），所以各裝置仍會收斂到伺服器的狀態。
- **刪除會清掉較舊的欄位**：刪除後再加入（例如移出書庫後又加回），舊的分類、釘選等欄位不會復活；刪除之後才寫入的欄位會保留。

## 5. 序號與拉取

- 每位使用者有一個遞增序號 `seq`。每次 `applied` 的記錄得到新的 `seq`，取代記錄原本的 `seq`。
- 伺服器在同一個交易中以 `update users set sync_seq = sync_seq + 1 ... returning` 取得序號，該列鎖讓同一使用者的推送依序提交，因此**提交順序與序號順序一致**，拉取不會漏掉序號較小但較晚提交的記錄。
- `GET /sync/changes?since=N` 回傳 `seq > N` 的記錄**完整狀態**（含 `seq`），依 `seq` 遞增排序；回應另有 `"seq"`：使用者目前的 `sync_seq`（與該頁同一快照，見 [e2ee.md](e2ee.md) §10.8）。

## 6. 用戶端套用

用戶端拉到伺服器記錄 `R` 時，對本機尚未推送的欄位使用相同規則合併，但**時鐘相等時以 `R` 為準**。本機已推送且未再修改的欄位，直接以 `R` 覆蓋。

推送成功後，伺服器回傳合併後的完整狀態，用戶端以同樣方式套用。

## 7. 墓碑清理與 410

- `deleted.value = true` 且最後一次變更超過保留期（**預設 90 天**，`SHINSOU_TOMBSTONE_RETENTION`，下限 48 小時）的記錄，由背景工作永久刪除；同時把 `users.sync_floor_seq` 提高到被刪記錄中最大的 `seq`。
- `since != 0` 且 `since < sync_floor_seq` 的拉取請求回 `410 resync_required`。推送時也帶上 `since`，同樣檢查。`since = 0`（完整拉取的第 1 頁）永遠不回 410，否則清理後的新裝置將無法開始同步；完整拉取的快照頁與追趕見 §8。重送一個**已經合併過**的批次（相同 `batchId`）時，伺服器先回傳當初保存的回應，不做這項檢查；用戶端下一次拉取才會收到 410。
- **完整拉取**：快照頁、游標（`pull`／`pullCursor`）、`pullCheckpoint` 與追趕的規則見 §8。游標只對它綁定的那一頁有效，不能用來讓增量拉取略過 floor。
- **舊狀態不一定先收到 410**：帶著舊狀態的請求會先遇到適用的 409（`e2ee_state_mismatch`、`e2ee_setup_required`、`e2ee_client_required`），這些檢查先於 410；只有狀態檢查都通過、游標又低於 floor 才是 410。
- 410 的錯誤內容帶 `"epoch": n`（帳號目前的 `users.sync_epoch`）與 `"lastResetEpoch": m`（最近一次重設之後的 epoch，從未重設為 0，[e2ee.md](e2ee.md) §10.4）。切換加密模式（[e2ee.md](e2ee.md) §10.3）是暫存後一次提交：提交之前舊資料原封不動，其他裝置照常同步；提交時伺服器在單一交易內以暫存的新 epoch 記錄**取代**舊記錄（不是清空後回填，墓碑與 `updated_at` 也一併保留）、把 `sync_epoch` 加一，並把 `sync_floor_seq` 提高到提交前 `sync_seq` + 1，所以其他裝置下一次拉取或推送（游標都不超過提交前的 `sync_seq`）都會收到 410。重設（[e2ee.md](e2ee.md) §10.4）才會清空記錄。
- push 的呼叫者 session 在 push 交易內、使用者列鎖之後再檢查一次（鎖序 users → devices，`401`），等鎖期間被撤銷、被取代或停權的 session 不會寫入。
- `sync_epoch > 0` 的帳號，push 必須帶 `Shinsou-E2EE-Epoch`（[e2ee.md](e2ee.md) §9），沒帶回 `409 e2ee_state_mismatch`；否則帳號切換後，不帶標頭的舊用戶端可以用 `since=0` 略過 floor 與已清掉的冪等回應，把舊 epoch 的內容合併進新狀態。epoch 0 的帳號維持選填。
- 墓碑清理（上一點）**略過**有進行中（`staging`）加密轉換的使用者：暫存期間來源記錄集合只會因推送而改變，不會因清理而縮小，`sync_floor_seq` 也不變（[e2ee.md](e2ee.md) §10.3.10）。
- 用戶端收到 410 時：
  0. **先**依 [e2ee.md](e2ee.md) §10.5 的順序檢查：(a) `lastResetEpoch` 大於本機上次同步的 epoch（中間發生過重設）；(b) `epoch` 與本機相信的不同。任一成立就不要直接拉取，先回讀 `GET /me/e2ee` 並依其狀態處理（重設後重新決定本機資料、解鎖、重新設定）。兩者都不成立的 410（墓碑被清除、游標太舊）才做下面的步驟，也只有這種情況才用 `since=0` 完整拉取並對帳。
  1. 依 §8 重新完整拉取（快照頁加追趕）。
  2. 追趕完成之後，本機有、伺服器沒有、且**上次成功同步後未曾修改**的記錄，視為已在其他裝置刪除，於本機刪除。
  3. 其餘本機修改照常推送。
- 已知限制：離線超過 90 天、且在離線期間修改過某筆已被他人刪除的記錄的裝置，會讓那筆記錄重新出現。這是可接受的取捨。

- **政策與快取**：伺服器的設定有一份記憶體快取，**只用於展示與功能開關**（`/.well-known/shinsou`、`GET /admin/settings`、分享／評論／註冊等開關；每個 `/api/v1/` 請求開始時都會從資料庫刷新一次，管理員更新提交後也立即發布），允許短暫落後。**凡是依 E2EE 政策決定寫入或授權的路徑，一律在自己的交易內直接讀設定列，不讀快取**：push（含 `PrecheckPush`）、`GET /sync/changes`、轉換的開始／提交、重設、`POST /works/disclose`、E2EE 社群限制的判斷。寫入路徑先取政策的 advisory lock（共用），再讀設定列，再鎖使用者列；`PATCH /admin/settings` 以獨佔模式持有同一把鎖直到提交。因此交易讀到的一定是已提交的最新值：PATCH 提交前開始的 push 在鎖上等，提交後依新政策判斷；不需要「未確認」狀態，也沒有 `503`。管理員提交結果不明（連線中斷）時只重讀快取供展示；確定回滾（`pgx.ErrTxCommitRollback` 或提交前的錯誤）不重讀。
- **接受分享**（`POST /shares/{id}/accept`）是**單一交易**：社群政策檢查（盲化帳號）、書庫的重查與寫入（`absentOrDeleted`，只對缺少的記錄或墓碑新增）、分享狀態的更新一起提交或一起回滾；鎖序為政策鎖 → 使用者列 → 分享列。`GET /me/e2ee` 與 `POST /works/disclose` 的政策與模式檢查同樣在交易內。
- **數字限制只套用在新寫入的值**：push 與暫存上傳的欄位值依 [e2ee.md](e2ee.md) §4.2 的數字規則（正規化後 ≤ 400 字元、|指數| ≤ 1000）檢查。伺服器上**已存在**的值（含 epoch 0 的既有資料）不重新驗證：合併後的大小檢查對無法正規化的舊值以它原本的位元組數計算，所以舊資料不會讓之後對同一筆記錄的推送失敗。
- **`PATCH /admin/settings` 的 `confirm`／`force` 檢查**讀取的是交易內（政策鎖之下）資料庫裡的設定，不是記憶體快取。
- **Email 驗證政策**：`PUT /me/email` 與忘記密碼在各自的交易內從設定列讀取（`email_required` 的判斷、是否寄信）；`verified` 閘門使用請求開頭刷新的快取。

## 8. 完整拉取（快照）

完整拉取是用戶端判定「伺服器沒有＝已刪除」的唯一依據。它由**有上界的快照頁**加上**一般增量的追趕**組成，「沒出現＝刪除」只能在追趕完成之後判定。實作：`internal/syncsvc/pull.go`、`service.go` 的 `changes`。

### 8.1 請求與回應

- **第 1 頁**：`GET /sync/changes?since=0[&limit=n]`，不可帶 `pull`。伺服器在這頁的 `REPEATABLE READ` 快照中讀 `startSeq = users.sync_seq`。
- **快照頁**只回 `since < seq ≤ startSeq` 的記錄，依 `seq` 遞增、最多 `limit` 筆，**不檢查 floor**。
- **還有下一頁**（`hasMore = true`）：回應帶 `pullCursor`，下一頁必須是 `since=<這頁的 nextSince>&pull=<pullCursor>`。每一頁都換發新的游標，舊的那張不能用在其他 `since`。
- **最後一頁**（`hasMore = false`）：
  - 不帶 `pullCursor`；
  - 帶 `pullCheckpoint = startSeq`；
  - `nextSince = startSeq`（不是最後一筆的 `seq`）。

  只有一頁的完整拉取（第 1 頁就結束）同樣適用。**空帳號**（`startSeq = 0`）在第一個快照頁就完成：`pullCheckpoint = 0`、`nextSince = 0`，沒有游標；用戶端沒有東西可追趕（從 0 追趕只會是另一次完整拉取），直接視為完成，下次同步仍從 0 開始。
- `seq` 欄位不變：該頁快照中的 `users.sync_seq`，只供參考。
- **追趕**：用戶端接著以一般增量 `since = pullCheckpoint`（不帶 `pull`）拉到 `hasMore = false`。追趕適用一般 floor 規則（§7）。

### 8.2 游標

- **格式**：`base64url(JSON).base64url(HMAC-SHA256)`，金鑰由伺服器的 CSRF 金鑰衍生（`shx-pull-cursor/v2`）。對用戶端是不透明字串，長度 ≤ 512。金鑰是必要設定：沒有金鑰的伺服器不能啟動，「不簽發、退回 floor 規則」的模式移除。
- **claims**（全部必填）：

  ```json
  { "v": 2, "u": "<user>", "d": "<devices.id>", "s": "<session id>", "e": <epoch>, "r": <lastResetEpoch>,
    "top": <startSeq>, "n": <下一頁的 since>, "t0": <開始的 unix 秒>, "x": <到期的 unix 秒> }
  ```

  其中 `x = min(t0 + 24h, 簽發時間 + 1h)`：閒置 1 小時（`PullCursorIdleTTL`），總長 24 小時（`PullCursorMaxAge`）。
- **驗證順序**（在認證、`limit`、`409 e2ee_client_required／e2ee_setup_required`、`409 e2ee_state_mismatch` **之後**）：
  1. `since = 0` 卻帶了 `pull`：`400 pull_cursor_invalid`。
  2. 格式或簽章錯、`v ≠ 2`、`u`／`d`／`s` 與呼叫者不同、`since ≠ n`：`400 pull_cursor_invalid`。
  3. `e` 或 `r` 與帳號目前的值不同：`410 resync_required`，`reason = "epoch_changed"`。
  4. `now ≥ x`：`410 resync_required`，`reason = "pull_expired"`。
  5. 通過：讀 `(n, top]`。
- **沒帶 `pull`、`since > 0`**：一般增量，`since < floor` 時回 `410 resync_required`，`reason = "floor"`。
- 410 一律帶 `epoch`、`lastResetEpoch`。`reason` 只供診斷，用戶端不得依它分流：任何 410 都照 §7 的步驟 0 判斷。
- 游標對 push 沒有作用；push 的 floor 檢查不變。
- **設定限制**：`SHINSOU_TOMBSTONE_RETENTION` 必須 ≥ 48 小時（`2 × PullCursorMaxAge`），否則伺服器拒絕啟動。

### 8.3 為什麼完整

- 令 T 為追趕最後一頁的快照時間，R 為 T 時存在的任一記錄：
  - `R.seq > startSeq`：追趕一定送到它。
  - `R.seq ≤ startSeq`：R 自開始以來沒有變更（`seq` 只增），當時就落在 `(0, startSeq]`，所以涵蓋它的快照頁一定送到了。

  因此沒有被送到的記錄，在 T 時都不存在。

  **這個保證只涵蓋有時間上限的快照階段**（游標總長 ≤ 24 小時，保留期 ≥ 48 小時）。追趕不在其中：追趕開始得太晚（例如用戶端在快照完成後隔了很久才送出追趕），期間被刪除的墓碑可能已被清掉、floor 已高於 `pullCheckpoint`，追趕就合法地回 `410 resync_required`（`reason = "floor"`），用戶端照 §8.4 重來；這不是錯誤，也不會留下殘缺的判定，因為「沒出現＝刪除」本來就要等追趕完成才下。
- 開始後被刪除的記錄，`seq` 會移到 `startSeq` 之上：
  - 它不在後面的快照頁，由追趕送出墓碑；
  - 墓碑若在追趕讀到前就被清掉，floor 會高於 `startSeq`（至少等於該墓碑的 `seq`），追趕就回 410，用戶端重來，不會在殘缺的集合上判定。
- 快照頁不檢查 floor 是安全的：被清掉而且 `seq ≤ startSeq` 的，只可能是開始前就已經是墓碑的記錄，「沒出現」就是它正確的結果。
- 開始時 `floor ≤ sync_seq = startSeq`。在保留期 ≥ 48 小時、游標總長 ≤ 24 小時的條件下，拉取期間被清掉的墓碑都在 `startSeq` 以下，所以從 `pullCheckpoint` 起的追趕不會因為清理而 410。只有轉換提交或重設會讓它 410，而這兩者都會改變 `epoch`。這個下限只保證拉取能完成，正確性不依賴它。

### 8.4 用戶端演算法（App 與網頁共用）

1. **快照階段**：從 `since=0` 起照 §8.1 分頁，每一頁的記錄都加入 `seen`（盲化帳號依 [e2ee.md](e2ee.md) 加入線上鍵，解不開 `ident` 的存活記錄另外標記）。最後一頁取 `checkpoint = pullCheckpoint`。
2. **追趕階段**：從 `checkpoint` 做一般增量，記錄同樣加入 `seen`。
3. **完成**：追趕到 `hasMore = false` 後，才把 watermark 設成追趕的最終 `nextSince`，並依 `seen` 判定「沒出現＝刪除」（§7 第 2 步）。
4. **錯誤**：

   | 回應 | 處理 |
   |---|---|
   | `400 pull_cursor_invalid` | 丟棄位置與 `seen`，從 `since=0` 重來 |
   | 同一個 `epoch` 與 `lastResetEpoch` 的 410（任何階段） | 同上 |
   | 不同 `epoch` 或 `lastResetEpoch` 的 410，或 `409 e2ee_state_mismatch` | 丟棄位置，依 §7 的步驟 0 處理 |

   同一次拉取最多重來 3 次（App）；網頁前端只重來 1 次，再發生就丟出 `resync_required` 讓使用者端處理。
5. **續拉**：用戶端可以持久化位置（階段、`since`、游標、epoch）以便續拉；需要 `seen` 的拉取（要判定刪除的）中斷後從 0 重來。

## 已知限制

- **其餘的社群寫入**（建立／刪除分享、評論、回覆、有幫助、檢舉）的「盲化帳號社群關閉」檢查（`socialWrite`）在處理器之前以資料庫目前已提交的值判斷，**不在**各自寫入的交易內：政策在檢查與寫入之間改變時，那一次請求可能依舊值通過。接受分享與揭露作品已在交易內。
- **訪客瀏覽（`visitorBrowsing`）與其他功能開關**（`sharing`、`reviews`、`passkeys`、`passwordless`、註冊政策）讀快取，快取在每個 `/api/v1/` 請求開頭刷新，切換的瞬間可能有一個請求依舊值處理。
- **舊版網頁登出不帶 body** 時伺服器照網頁工作階段 cookie 決定目標，舊分頁的登出可能結束同一瀏覽器較新的登入（見 `passkey.md` §15）。新版前端永遠帶 `sessionId`。
- **串流（`/sync/stream`）的 Email 驗證檢查**只在連線建立時做一次；連線建立之後政策改成要求驗證，已連上的串流不會被中斷（它只傳 `seq` 與事件，不傳資料）。
