-- +goose Up
-- 端對端加密（E2EE v1）。設計見 docs/spec/e2ee.md。

-- encryption：none（明文）、e2ee（欄位加密）、e2ee_blinded（欄位加密並盲化記錄鍵）。
-- sync_epoch：每次切換模式或輪替金鑰加一；none 帳號從 0 開始。
alter table users add column encryption text not null default 'none'
    check (encryption in ('none', 'e2ee', 'e2ee_blinded'));
alter table users add column sync_epoch int not null default 0 check (sync_epoch >= 0);

-- 伺服器只當不透明文件儲存，結構驗證見 internal/e2ee.ValidateKeyring。
-- version 從 1 開始，每次更新加一，也是 ETag。
create table user_keyrings (
    user_id           uuid primary key references users(id) on delete cascade,
    version           int not null check (version >= 1),
    epoch             int not null check (epoch >= 1),
    body              jsonb not null,
    updated_at        timestamptz not null default now(),
    updated_by_device uuid references devices(id) on delete set null
);

-- 盲化帳號主動揭露的作品（讓分享與評論的權限檢查可以成立）。
create table work_disclosures (
    user_id      uuid not null references users(id) on delete cascade,
    work_id      bigint not null references works(id) on delete cascade,
    disclosed_at timestamptz not null default now(),
    primary key (user_id, work_id)
);
create index work_disclosures_work_idx on work_disclosures (work_id);

-- 裝置轉移信箱：新裝置放公鑰，舊裝置放密文，10 分鐘到期，由 jobs 清理。
create table e2ee_handoffs (
    id             uuid primary key,
    user_id        uuid not null references users(id) on delete cascade,
    -- 建立請求的（新）裝置：只有它能輪詢取走密文；舊裝置的列表與回覆不含自己建立的請求。
    device_id      uuid not null references devices(id) on delete cascade,
    new_device_pub bytea not null check (octet_length(new_device_pub) = 32),
    device_name    text not null,
    sealed         bytea,
    created_at     timestamptz not null default now(),
    expires_at     timestamptz not null
);
create index e2ee_handoffs_user_idx on e2ee_handoffs (user_id);
create index e2ee_handoffs_expires_idx on e2ee_handoffs (expires_at);

-- +goose Down
-- 加密帳號的同步資料是密文，降版後伺服器端與用戶端都無法再讀：有這種帳號時拒絕降版。
-- +goose StatementBegin
do $$
begin
    if exists (select 1 from users where encryption <> 'none') then
        raise exception 'cannot roll back 00007: end-to-end encrypted accounts exist and their synced data would become unreadable; turn encryption off for them first';
    end if;
end $$;
-- +goose StatementEnd
drop table e2ee_handoffs;
drop table work_disclosures;
drop table user_keyrings;
alter table users drop column sync_epoch;
alter table users drop column encryption;
