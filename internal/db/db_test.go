package db_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/aluo96078/shinsou_sync_service/internal/db"
	"github.com/aluo96078/shinsou_sync_service/internal/testutil"
	"github.com/aluo96078/shinsou_sync_service/migrations"
)

func TestMigrationsApplyAndAreIdempotent(t *testing.T) {
	d := testutil.NewDB(t)
	ctx := context.Background()
	n, err := db.Migrate(ctx, d.URL, d.Schema)
	if err != nil || n != 0 {
		t.Fatalf("second migrate = %d, %v; want 0, nil", n, err)
	}
	var count int
	if err := d.Pool.QueryRow(ctx, `select count(*) from information_schema.tables where table_schema = $1 and table_name = 'sync_records'`, d.Schema).Scan(&count); err != nil || count != 1 {
		t.Fatalf("sync_records missing: %d %v", count, err)
	}
}

// TestPackageKindMigrationUpDown checks that 00005 admits package records and that rolling it
// back deletes them and restores the original seven kinds.
func TestPackageKindMigrationUpDown(t *testing.T) {
	d := testutil.NewDB(t)
	ctx := context.Background()
	user := "00000000-0000-4000-8000-000000000001"
	if _, err := d.Pool.Exec(ctx, `insert into users (id, username, password_hash) values ($1, 'pkg', 'x')`, user); err != nil {
		t.Fatal(err)
	}
	insert := func(kind, key string, seq int) error {
		_, err := d.Pool.Exec(ctx, `insert into sync_records (user_id, kind, key, seq) values ($1, $2, $3, $4)`, user, kind, key, seq)
		return err
	}
	if err := insert("package", "com.example.manhuagui", 1); err != nil {
		t.Fatalf("package record rejected after up: %v", err)
	}
	if err := insert("setting", "reader.fontSize", 2); err != nil {
		t.Fatal(err)
	}

	cfg, err := pgx.ParseConfig(d.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = d.Schema
	sqlDB := stdlib.OpenDB(*cfg)
	defer sqlDB.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.DownTo(ctx, 4); err != nil {
		t.Fatalf("down to 4: %v", err)
	}
	var n int
	if err := d.Pool.QueryRow(ctx, `select count(*) from sync_records where kind = 'package'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("package records after down = %d, %v; want 0", n, err)
	}
	if err := d.Pool.QueryRow(ctx, `select count(*) from sync_records`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("records after down = %d, %v; want the setting kept", n, err)
	}
	if err := insert("package", "com.example.manhuagui", 3); err == nil {
		t.Fatal("package record accepted after down")
	}
	if _, err := provider.Up(ctx); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if err := insert("package", "com.example.manhuagui", 4); err != nil {
		t.Fatalf("package record rejected after up again: %v", err)
	}
}

// TestDowngradeGuards checks that rolling back 00006 and 00007 refuses when it would lock out or
// corrupt an account, and goes through once those accounts are gone.
func TestDowngradeGuards(t *testing.T) {
	d := testutil.NewDB(t)
	ctx := context.Background()
	user := "00000000-0000-4000-8000-000000000002"
	if _, err := d.Pool.Exec(ctx, `insert into users (id, username, password_hash) values ($1, 'dg', 'x')`, user); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig(d.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = d.Schema
	sqlDB := stdlib.OpenDB(*cfg)
	defer sqlDB.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	version := func() int64 {
		v, err := provider.GetDBVersion(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	top := version()

	// 00007: an encrypted account blocks the roll-back and nothing is dropped.
	if _, err := d.Pool.Exec(ctx, `update users set encryption = 'e2ee', sync_epoch = 1 where id = $1`, user); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.DownTo(ctx, 6); err == nil || !strings.Contains(err.Error(), "00007") {
		t.Fatalf("down past 00007 with an encrypted account: %v", err)
	}
	var n int
	if err := d.Pool.QueryRow(ctx, `select count(*) from information_schema.tables where table_schema = $1 and table_name = 'user_keyrings'`, d.Schema).Scan(&n); err != nil || n != 1 {
		t.Fatalf("the refused down-migration dropped user_keyrings (%d, %v)", n, err)
	}
	if v := version(); v < 7 {
		t.Fatalf("version moved to %d", v)
	}
	if _, err := d.Pool.Exec(ctx, `update users set encryption = 'none', sync_epoch = 0 where id = $1`, user); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.DownTo(ctx, 6); err != nil {
		t.Fatalf("down to 6 with no encrypted account: %v", err)
	}

	// 00006: a passkey-only account blocks the roll-back.
	if _, err := d.Pool.Exec(ctx, `update users set password_hash = null where id = $1`, user); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.DownTo(ctx, 5); err == nil || !strings.Contains(err.Error(), "00006") {
		t.Fatalf("down past 00006 with a passkey-only account: %v", err)
	}
	if err := d.Pool.QueryRow(ctx, `select count(*) from information_schema.tables where table_schema = $1 and table_name = 'webauthn_credentials'`, d.Schema).Scan(&n); err != nil || n != 1 {
		t.Fatalf("the refused down-migration dropped webauthn_credentials (%d, %v)", n, err)
	}
	if _, err := d.Pool.Exec(ctx, `update users set password_hash = 'x' where id = $1`, user); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.DownTo(ctx, 5); err != nil {
		t.Fatalf("down to 5: %v", err)
	}
	if _, err := provider.UpTo(ctx, top); err != nil {
		t.Fatalf("up again: %v", err)
	}
}

// TestDowngradeDropsBindings checks that rolling back 00010 and 00011 first removes the hand-off
// codes and ceremonies that depend on the columns it drops, and that rolling forward works again.
func TestDowngradeDropsBindings(t *testing.T) {
	d := testutil.NewDB(t)
	ctx := context.Background()
	user, device := "00000000-0000-4000-8000-000000000003", "00000000-0000-4000-8000-000000000004"
	for _, q := range []string{
		`insert into users (id, username, password_hash) values ('` + user + `', 'db', 'x')`,
		`insert into devices (id, user_id, sync_device_id, name, platform) values ('` + device + `', '` + user + `', 'android-1', 'p', 'android')`,
		`insert into app_auth_codes (code_hash, user_id, code_challenge, redirect_uri, device, intent, expires_at, source_device_id, source_session_id)
			values ('\x01', '` + user + `', 'c', 'shinsou://auth/callback', '{}', 'login', now() + interval '1 minute', '` + device + `', gen_random_uuid())`,
		`insert into webauthn_ceremonies (id, user_id, kind, session, expires_at, session_id, intent)
			values (gen_random_uuid(), '` + user + `', 'reauth', '{}', now() + interval '1 minute', gen_random_uuid(), 'reauth')`,
	} {
		if _, err := d.Pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if _, err := d.Pool.Exec(ctx, `insert into instance_settings (key, value) values ('jwt_signing_key', '"x"') on conflict (key) do nothing`); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig(d.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = d.Schema
	sqlDB := stdlib.OpenDB(*cfg)
	defer sqlDB.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	top, err := provider.GetDBVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.DownTo(ctx, 9); err != nil {
		t.Fatalf("down to 9: %v", err)
	}
	var codes, ceremonies int
	if err := d.Pool.QueryRow(ctx, `select (select count(*) from app_auth_codes), (select count(*) from webauthn_ceremonies where kind = 'reauth')`).Scan(&codes, &ceremonies); err != nil {
		t.Fatal(err)
	}
	if codes != 0 || ceremonies != 0 {
		t.Fatalf("after down: %d codes, %d ceremonies, want none", codes, ceremonies)
	}
	var keys int
	if err := d.Pool.QueryRow(ctx, `select count(*) from instance_settings where key = 'jwt_signing_key'`).Scan(&keys); err != nil || keys != 0 {
		t.Fatalf("00012 down must rotate the access token signing key: %d, %v", keys, err)
	}
	if _, err := provider.UpTo(ctx, top); err != nil {
		t.Fatalf("up again: %v", err)
	}
}

// TestStagedTransitionMigrationUpDown checks that rolling back 00013 simply discards the staging
// area (no guard: the account's own data never depended on it) and that rolling forward works again.
func TestStagedTransitionMigrationUpDown(t *testing.T) {
	d := testutil.NewDB(t)
	ctx := context.Background()
	user, device := "00000000-0000-4000-8000-000000000005", "00000000-0000-4000-8000-000000000006"
	for _, q := range []string{
		`insert into users (id, username, password_hash) values ('` + user + `', 'st', 'x')`,
		`insert into devices (id, user_id, name, platform, sync_device_id) values ('` + device + `', '` + user + `', 'phone', 'android', 'sd')`,
		`insert into sync_records (user_id, kind, key, fields, clocks, seq) values ('` + user + `', 'package', 'p', '{}', '{}', 1)`,
		`insert into e2ee_transitions (id, user_id, device_id, state, from_mode, to_mode, from_epoch, keyring, request_hash, expires_at)
			values ('00000000-0000-4000-8000-000000000007', '` + user + `', '` + device + `', 'staging', 'none', 'none', 0, null, '\x00', now() + interval '1 day')`,
		`insert into e2ee_transition_records (transition_pk, source_kind, source_key, source_seq, omit)
			select pk, 'package', 'p', 1, true from e2ee_transitions where id = '00000000-0000-4000-8000-000000000007'`,
	} {
		if _, err := d.Pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	cfg, err := pgx.ParseConfig(d.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = d.Schema
	sqlDB := stdlib.OpenDB(*cfg)
	defer sqlDB.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	top, err := provider.GetDBVersion(ctx)
	if err != nil || top < 13 {
		t.Fatalf("version %d, %v", top, err)
	}
	if _, err := provider.DownTo(ctx, 12); err != nil {
		t.Fatalf("down to 12 with a staging transition: %v", err)
	}
	var n int
	if err := d.Pool.QueryRow(ctx, `select count(*) from information_schema.tables where table_schema = $1 and table_name like 'e2ee_transition%'`, d.Schema).Scan(&n); err != nil || n != 0 {
		t.Fatalf("staging tables after the down-migration = %d, %v", n, err)
	}
	if err := d.Pool.QueryRow(ctx, `select count(*) from sync_records where user_id = $1`, user).Scan(&n); err != nil || n != 1 {
		t.Fatalf("the account's records after the down-migration = %d, %v", n, err)
	}
	if err := d.Pool.QueryRow(ctx, `select count(*) from information_schema.columns where table_schema = $1 and table_name = 'users' and column_name like 'last_reset%'`, d.Schema).Scan(&n); err != nil || n != 0 {
		t.Fatalf("last_reset columns after the down-migration = %d, %v", n, err)
	}
	if _, err := provider.UpTo(ctx, top); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if err := d.Pool.QueryRow(ctx, `select count(*) from e2ee_transitions`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("transitions after up again = %d, %v", n, err)
	}
}
