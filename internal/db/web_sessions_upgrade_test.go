package db_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/aluo96078/shinsou_sync_service/internal/testutil"
	"github.com/aluo96078/shinsou_sync_service/migrations"
)

// Upgrading an existing database: 00001-00014 applied, data of the old design in it, then 00015 runs.
// A browser's refresh rows are gone whatever their channel says (rows from before 00014 have none),
// an app's rows stay, no device is revoked.
func TestMigration00015InvalidatesOldBrowserCredentials(t *testing.T) {
	d := testutil.NewDB(t)
	ctx := context.Background()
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
	// the state before 00015
	if _, err := provider.DownTo(ctx, 14); err != nil {
		t.Fatalf("down to 14: %v", err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := d.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	user := "00000000-0000-4000-8000-0000000000a1"
	exec(`insert into users (id, username, password_hash) values ($1, 'old', 'x')`, user)
	dev := func(id, platform string) {
		exec(`insert into devices (id, user_id, sync_device_id, name, platform) values ($1, $2, $3, 'd', $4)`, id, user, platform+"-"+id[len(id)-4:], platform)
	}
	browserNull := "00000000-0000-4000-8000-00000000b001"   // a browser from before 00014: no channel
	browserWeb := "00000000-0000-4000-8000-00000000b002"    // a browser tagged web
	browserNative := "00000000-0000-4000-8000-00000000b003" // a browser whose row says native (made at the native endpoint)
	appNull := "00000000-0000-4000-8000-00000000a001"       // an app from before 00014: no channel
	appNative := "00000000-0000-4000-8000-00000000a002"
	for _, id := range []string{browserNull, browserWeb, browserNative} {
		dev(id, "web")
	}
	dev(appNull, "android")
	dev(appNative, "ios")
	row := func(hash byte, device string, channel any) {
		h := make([]byte, 32)
		h[0] = hash
		exec(`insert into refresh_tokens (token_hash, device_id, expires_at, channel) values ($1, $2, now() + interval '1 day', $3)`, h, device, channel)
	}
	row(1, browserNull, nil)
	row(2, browserWeb, "web")
	row(3, browserNative, "native")
	row(4, appNull, nil)
	row(5, appNative, "native")

	if _, err := provider.UpTo(ctx, 15); err != nil {
		t.Fatalf("up to 15: %v", err)
	}
	var kept []int
	rows, err := d.Pool.Query(ctx, `select get_byte(token_hash, 0) from refresh_tokens order by 1`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var b int
		if err := rows.Scan(&b); err != nil {
			t.Fatal(err)
		}
		kept = append(kept, b)
	}
	rows.Close()
	if len(kept) != 2 || kept[0] != 4 || kept[1] != 5 {
		t.Fatalf("rows left after 00015 = %v, want only the apps' (4, 5)", kept)
	}
	var revoked int
	if err := d.Pool.QueryRow(ctx, `select count(*) from devices where revoked_at is not null`).Scan(&revoked); err != nil || revoked != 0 {
		t.Fatalf("revoked devices = %d (%v): the browsers' devices are kept", revoked, err)
	}
	var n int
	if err := d.Pool.QueryRow(ctx, `select count(*) from web_sessions`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("web_sessions = %d (%v)", n, err)
	}
}

// 00016 goes up and down: the column is 32 bytes at most, and down removes it.
func TestMigration00016RefreshAttempt(t *testing.T) {
	d := testutil.NewDB(t)
	ctx := context.Background()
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
	hasColumn := func() bool {
		var n int
		if err := d.Pool.QueryRow(ctx, `select count(*) from information_schema.columns where table_schema = $1 and table_name = 'refresh_tokens' and column_name = 'rotated_attempt'`, d.Schema).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	if !hasColumn() {
		t.Fatal("no column after up")
	}
	user, dev := "00000000-0000-4000-8000-0000000000c1", "00000000-0000-4000-8000-0000000000c2"
	if _, err := d.Pool.Exec(ctx, `insert into users (id, username, password_hash) values ($1, 'm16', 'x')`, user); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Pool.Exec(ctx, `insert into devices (id, user_id, sync_device_id, name, platform) values ($1, $2, 'android-m16', 'd', 'android')`, dev, user); err != nil {
		t.Fatal(err)
	}
	insert := func(hash []byte, attempt []byte) error {
		_, err := d.Pool.Exec(ctx, `insert into refresh_tokens (token_hash, device_id, expires_at, rotated_attempt) values ($1, $2, now() + interval '1 day', $3)`, hash, dev, attempt)
		return err
	}
	h := func(b byte) []byte { x := make([]byte, 32); x[0] = b; return x }
	if err := insert(h(1), make([]byte, 32)); err != nil {
		t.Fatalf("32 bytes: %v", err)
	}
	if err := insert(h(2), nil); err != nil {
		t.Fatalf("null: %v", err)
	}
	if err := insert(h(3), make([]byte, 31)); err == nil {
		t.Fatal("31 bytes accepted")
	}
	if _, err := provider.DownTo(ctx, 15); err != nil {
		t.Fatalf("down: %v", err)
	}
	if hasColumn() {
		t.Fatal("column still there after down")
	}
	if _, err := provider.UpTo(ctx, 16); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if !hasColumn() {
		t.Fatal("no column after up again")
	}
}
