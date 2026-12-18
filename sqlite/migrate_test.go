package sqlite_test

import (
	"database/sql"
	"path/filepath"
	"sync"
	"testing"

	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

// readmeDSN is the end of the DSN in the README.
const readmeDSN = "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"

func openFile(t *testing.T, path, settings string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// Two processes may start on one file at once, for example when a service is replaced without a pause.
func TestUpgradeInParallel(t *testing.T) {
	for range 15 {
		path := filepath.Join(t.TempDir(), "app.db")
		db := openFile(t, path, readmeDSN)
		mustExec(t, db, `CREATE TABLE auth_schema (version INTEGER NOT NULL)`)
		mustExec(t, db, sqlite.Migrations[0])
		mustExec(t, db, `INSERT INTO auth_schema (version) VALUES (1)`)
		mustExec(t, db, `INSERT INTO auth_users (id, username, role, created_at) VALUES ('u1', 'fox', 'admin', 1)`)

		start := make(chan struct{})
		errs := make([]error, 4)
		var wg sync.WaitGroup
		for i := range errs {
			process := openFile(t, path, readmeDSN)
			if err := process.Ping(); err != nil { // connected before the race begins
				t.Fatal(err)
			}
			wg.Go(func() {
				<-start
				_, errs[i] = sqlite.New(t.Context(), process, sqlite.Options{})
			})
		}
		close(start)
		wg.Wait()
		for _, err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		if n, want := queryInt(t, db, `SELECT COUNT(*) FROM auth_schema`), len(sqlite.Migrations); n != want {
			t.Fatalf("%d versions recorded, want %d", n, want)
		}
		if n := queryInt(t, db, `SELECT COUNT(*) FROM auth_users`); n != 1 {
			t.Fatal("the user is gone")
		}
	}
}

// Nothing is missing on most starts, and then the service must not wait for a writer, such as a long backup.
func TestUpToDateDatabaseIsNotWrittenTo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.db")
	db := openFile(t, path, readmeDSN)
	if _, err := sqlite.New(t.Context(), db, sqlite.Options{}); err != nil {
		t.Fatal(err)
	}
	writer, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.ExecContext(t.Context(), `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{"", "&_txlock=immediate"} {
		other := openFile(t, path, "?_pragma=busy_timeout(0)"+extra) // a wait would be an error
		if _, err := sqlite.New(t.Context(), other, sqlite.Options{}); err != nil {
			t.Errorf("%q: %v", extra, err)
		}
	}
	if _, err := writer.ExecContext(t.Context(), `ROLLBACK`); err != nil {
		t.Fatal(err)
	}
}

// A refused or failed migration leaves the database as it was, and its connection usable.
func TestFailedMigrationLeavesNothing(t *testing.T) {
	db := openFile(t, filepath.Join(t.TempDir(), "app.db"), readmeDSN)
	db.SetMaxOpenConns(1)
	mustExec(t, db, `CREATE TABLE auth_sessions (mine TEXT)`) // the second migration fails
	if _, err := sqlite.New(t.Context(), db, sqlite.Options{}); err == nil {
		t.Fatal("no error")
	}
	if n := queryInt(t, db, `SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'auth\_%' ESCAPE '\'`); n != 1 {
		t.Errorf("%d tables and indexes, want only the one from before", n)
	}
	mustExec(t, db, `DROP TABLE auth_sessions`)
	if _, err := sqlite.New(t.Context(), db, sqlite.Options{}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `INSERT INTO auth_schema (version) VALUES (99)`)
	if _, err := sqlite.New(t.Context(), db, sqlite.Options{}); err == nil {
		t.Error("a database from a newer version was accepted")
	}
}
