package ingest

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nginx-pulse/internal/db"
	"nginx-pulse/internal/geoip"
)

func TestTailerResumeAfterFullQueue(t *testing.T) {
	dir := t.TempDir()
	store, err := db.Open(filepath.Join(dir, "logs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	geo := geoip.New("")
	defer geo.Close()
	path := filepath.Join(dir, "access.log")
	line := `{"time":"2026-12-06T10:00:05+08:00","host":"app.example.test","remote_addr":"192.0.2.35","status":200,"uri":"/"}` + "\n"
	if err := os.WriteFile(path, []byte(line+line), 0600); err != nil {
		t.Fatal(err)
	}
	p := NewPipeline(store)
	p.ch = make(chan *ParsedLog, 1)
	m := NewMultiTailer(p, geo)
	ctx := context.Background()
	defer m.Reload(ctx, nil)
	m.Reload(ctx, []string{path, " " + path})
	if len(m.Paths()) != 1 {
		t.Fatal("duplicate reader")
	}
	deadline := time.Now().Add(4 * time.Second)
	for len(p.ch) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	m.Reload(ctx, nil)
	if len(p.ch) != 1 {
		t.Fatal("missing first record")
	}
	<-p.ch
	m.Reload(ctx, []string{path})
	select {
	case <-p.ch:
	case <-time.After(4 * time.Second):
		t.Fatal("skipped second record after cancellation")
	}
	m.Reload(ctx, nil)
	if len(p.ch) != 0 {
		t.Fatal("replayed first record")
	}
}

func TestTailerCheckpointRollbackRetryAndRestart(t *testing.T) {
	dir := t.TempDir()
	store, err := db.Open(filepath.Join(dir, "logs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	geo := geoip.New("")
	defer geo.Close()
	path := filepath.Join(dir, "access.log")
	line := `{"host":"app.example.test","remote_addr":"192.0.2.35","status":200,"uri":"/"}` + "\n"
	contents := strings.Repeat("x", 128*1024) + line + line
	if err := os.WriteFile(path, []byte(contents+line[:20]), 0600); err != nil {
		t.Fatal(err)
	}
	p := NewPipeline(store)
	m := NewMultiTailer(p, geo)
	ctx := context.Background()
	defer m.Reload(ctx, nil)
	m.Reload(ctx, []string{path})
	var rec *ParsedLog
	select {
	case rec = <-p.ch:
	case <-time.After(4 * time.Second):
		t.Fatal("no complete record")
	}
	m.Reload(ctx, nil)
	if len(p.ch) != 0 || rec.checkpoint.offset != int64(len(contents)) {
		t.Fatal("oversized or partial line was interpreted as a record")
	}
	if _, err := readCheckpoint(store.DB, path); err != sql.ErrNoRows {
		t.Fatalf("checkpoint advanced before flush: %v", err)
	}
	if _, err := store.DB.Exec(`CREATE TRIGGER fail_write BEFORE INSERT ON agg_hour BEGIN SELECT RAISE(ABORT, 'injected failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := p.FlushBatch([]*ParsedLog{rec}); err == nil {
		t.Fatal("expected rollback")
	}
	if _, err := readCheckpoint(store.DB, path); err != sql.ErrNoRows {
		t.Fatal("checkpoint survived rollback")
	}
	if _, err := store.DB.Exec("DROP TRIGGER fail_write"); err != nil {
		t.Fatal(err)
	}
	if err := p.FlushBatch([]*ParsedLog{rec}); err != nil {
		t.Fatal(err)
	}
	if cp, err := readCheckpoint(store.DB, path); err != nil || cp.offset != int64(len(contents)) {
		t.Fatalf("wrong committed checkpoint: %+v %v", cp, err)
	}
	var pv, uv int
	if err := store.DB.QueryRow("SELECT pv,uv FROM agg_minute").Scan(&pv, &uv); err != nil || pv != 1 || uv != 1 {
		t.Fatalf("pv=%d uv=%d: %v", pv, uv, err)
	}
	if err := os.WriteFile(path, []byte(contents+line), 0600); err != nil {
		t.Fatal(err)
	}
	restarted := NewMultiTailer(p, geo)
	restarted.Reload(ctx, []string{path})
	defer restarted.Reload(ctx, nil)
	select {
	case next := <-p.ch:
		if next.checkpoint.offset != int64(len(contents+line)) {
			t.Fatal("replayed committed line")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("skipped partial line on restart")
	}
}

func TestWriterRetriesWithoutAdvancingPastFailure(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "logs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	// The first commit attempt fails until the temporary trigger is removed.
	if _, err := store.DB.Exec(`CREATE TRIGGER fail_write BEFORE INSERT ON access_logs BEGIN SELECT RAISE(ABORT, 'busy'); END`); err != nil {
		t.Fatal(err)
	}
	p := NewPipeline(store)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); p.Run(ctx) }()
	defer func() { cancel(); <-done }()
	for i := 1; i <= BatchMaxSize; i++ {
		p.Enqueue(ctx, &ParsedLog{Host: "a.example", RealIP: "192.0.2.31", Ts: 3700, checkpoint: tailCheckpoint{path: "a", offset: int64(i)}})
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(p.ch) > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := store.DB.Exec("DROP TRIGGER fail_write"); err != nil {
		t.Fatal(err)
	}
	for time.Now().Before(deadline) {
		cp, err := readCheckpoint(store.DB, "a")
		if err == nil && cp.offset == BatchMaxSize {
			var n int
			if err := store.DB.QueryRow("SELECT COUNT(*) FROM access_logs").Scan(&n); err != nil || n != BatchMaxSize {
				t.Fatalf("count=%d err=%v", n, err)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("failed batch was not retried")
}

func TestTailerRotationUsesLastOffsetForEachFile(t *testing.T) {
	dir := t.TempDir()
	store, err := db.Open(filepath.Join(dir, "logs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	g := geoip.New("")
	defer g.Close()
	p := NewPipeline(store)
	m := NewMultiTailer(p, g)
	ctx := context.Background()
	path := filepath.Join(dir, "access.log")
	line := `{"host":"a.example","status":200,"remote_addr":"192.0.2.5","uri":"/one"}` + "\n"
	if err := os.WriteFile(path, []byte(line+line), 0600); err != nil {
		t.Fatal(err)
	}
	next := func() *ParsedLog {
		t.Helper()
		select {
		case item := <-p.ch:
			return item
		case <-time.After(4 * time.Second):
			t.Fatal("missing log")
		}
		return nil
	}
	m.Reload(ctx, []string{path})
	defer m.Reload(ctx, nil)
	one, two := next(), next()
	m.Reload(ctx, nil)
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(line+line+line), 0600); err != nil {
		t.Fatal(err)
	}
	m.Reload(ctx, []string{path})
	rotated := next()
	if rotated.checkpoint.offset != int64(len(line)) {
		t.Fatal("reused an offset from a different file")
	}
	other := &ParsedLog{Ts: one.Ts, Host: "b.example", RealIP: one.RealIP, checkpoint: tailCheckpoint{path: "other", offset: 215}}
	if err := p.FlushBatch([]*ParsedLog{one, two, other, rotated}); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]int64{path: int64(len(line)), "other": 215} {
		if cp, err := readCheckpoint(store.DB, file); err != nil || cp.offset != want {
			t.Fatalf("checkpoint=%+v want=%d err=%v", cp, want, err)
		}
	}
}
