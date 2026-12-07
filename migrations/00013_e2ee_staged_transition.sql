-- +goose Up
-- E2EE 暫存提交轉換（staged transition）。設計見 docs/spec/e2ee.md §10.3。
-- 取代舊的「先清空、再由用戶端回填」流程：舊資料在提交的那一刻才被原子地換掉。

-- 最近一次重設（POST /me/e2ee/reset）之後的 epoch 與 sync_seq；從未重設為 0。任何裝置用它判斷自己上次
-- 同步的 epoch 到現在之間有沒有發生過重設（docs/spec/e2ee.md §10.4）。
alter table users add column last_reset_epoch int not null default 0 check (last_reset_epoch >= 0);
alter table users add column last_reset_seq bigint not null default 0;

create table e2ee_transitions (
    pk              uuid primary key default gen_random_uuid(),  -- 內部主鍵，子表引用它
    id              uuid not null,                          -- 用戶端產生；對外識別是 (user_id, id)，不同帳號可用同一個 id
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
    -- 與 sync_records.kind 的檢查一致（00005_package_kind.sql 加入了 package）。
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
-- 暫存資料是暫時性的：降版時進行中的轉換直接消失。舊資料在提交之前本來就沒動過，已提交的轉換
-- 結果（users、sync_records、user_keyrings）也不依賴這三張表，所以不需要拒絕降版的防護。
drop table e2ee_transition_works;
drop table e2ee_transition_records;
drop table e2ee_transitions;
alter table users drop column last_reset_seq;
alter table users drop column last_reset_epoch;
