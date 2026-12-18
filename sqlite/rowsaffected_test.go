package sqlite_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"

	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

// A driver that cannot say how many rows a statement changed must not make a refused deletion
// look like a success: the only admin would be reported as deleted.
func TestDeleteUserReportsAnUnknownRowCount(t *testing.T) {
	db := openDB(t)
	s, err := sqlite.New(t.Context(), db, sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	admin := newUser("u1", "fox", "")
	admin.Role = "admin"
	if _, err := s.CreateUser(t.Context(), admin); err != nil {
		t.Fatal(err)
	}

	uncounted := sql.OpenDB(uncountedConnector{db.Driver(), dsnOf(t, db)})
	t.Cleanup(func() { uncounted.Close() })
	s, err = sqlite.New(t.Context(), uncounted, sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(t.Context(), "u1"); !errors.Is(err, errUncounted) {
		t.Fatalf("got %v, want the driver's error", err)
	}
}

func dsnOf(t *testing.T, db *sql.DB) string {
	t.Helper()
	var path string
	if err := db.QueryRow(`SELECT file FROM pragma_database_list WHERE name = 'main'`).Scan(&path); err != nil {
		t.Fatal(err)
	}
	return "file:" + path
}

var errUncounted = errors.New("rows were not counted")

// uncountedConnector opens connections whose results have no row count. Embedding only the basic
// interfaces hides the driver's faster ways, so every statement goes through uncountedStmt.
type uncountedConnector struct {
	driver driver.Driver
	dsn    string
}

func (c uncountedConnector) Driver() driver.Driver { return c.driver }
func (c uncountedConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := c.driver.Open(c.dsn)
	return uncountedConn{conn}, err
}

type uncountedConn struct{ driver.Conn }

func (c uncountedConn) Prepare(query string) (driver.Stmt, error) {
	stmt, err := c.Conn.Prepare(query)
	return uncountedStmt{stmt}, err
}

type uncountedStmt struct{ driver.Stmt }

func (s uncountedStmt) Exec(args []driver.Value) (driver.Result, error) {
	_, err := s.Stmt.Exec(args)
	return uncountedResult{}, err
}

type uncountedResult struct{}

func (uncountedResult) LastInsertId() (int64, error) { return 0, errUncounted }
func (uncountedResult) RowsAffected() (int64, error) { return 0, errUncounted }
