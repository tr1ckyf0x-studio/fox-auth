package sqlite_test

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

var t0 = time.Unix(1_800_000_000, 0)

func sessionAt(id string, created time.Time) foxauth.Session {
	return foxauth.Session{ID: id, UserAgent: "test", CreatedAt: created, LastSeen: created, ExpiresAt: created.Add(time.Hour)}
}

func TestSessionRoundTrip(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if _, err := s.CreateUser(ctx, newUser("u1", "fox", "")); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, "u1", sessionAt("s1", t0), []byte("hash1")); err != nil {
		t.Fatal(err)
	}

	sess, user, err := s.SessionUser(ctx, []byte("hash1"))
	if err != nil {
		t.Fatal(err)
	}
	if sess != sessionAt("s1", t0) || user.ID != "u1" {
		t.Fatalf("got %+v, %+v", sess, user)
	}
	if _, _, err := s.SessionUser(ctx, []byte("other")); !errors.Is(err, foxauth.ErrNotFound) {
		t.Fatalf("unknown token: %v", err)
	}

	later := t0.Add(48 * time.Hour)
	if err := s.TouchSession(ctx, "s1", later, later.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	sess, _, _ = s.SessionUser(ctx, []byte("hash1"))
	if !sess.LastSeen.Equal(later) || !sess.ExpiresAt.Equal(later.Add(time.Hour)) {
		t.Fatalf("touch not stored: %+v", sess)
	}
}

func TestSessionsOfOneUser(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	for _, id := range []string{"u1", "u2"} {
		if _, err := s.CreateUser(ctx, newUser(id, id+"name", "")); err != nil {
			t.Fatal(err)
		}
	}
	for i, c := range []struct{ user, id string }{{"u1", "a"}, {"u1", "b"}, {"u1", "c"}, {"u2", "z"}} {
		if err := s.CreateSession(ctx, c.user, sessionAt(c.id, t0.Add(time.Duration(i)*time.Minute)), []byte("h"+c.id)); err != nil {
			t.Fatal(err)
		}
	}

	list, err := s.Sessions(ctx, "u1")
	if err != nil || len(list) != 3 || list[0].ID != "c" {
		t.Fatalf("newest first expected: %+v, %v", list, err)
	}

	// Another user's id is "not found": nobody may end somebody else's session.
	if err := s.DeleteSession(ctx, "u2", "a"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Fatalf("foreign delete: %v", err)
	}
	if err := s.DeleteSession(ctx, "u1", "a"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSessionsExcept(ctx, "u1", "c"); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.Sessions(ctx, "u1"); len(list) != 1 || list[0].ID != "c" {
		t.Fatalf("after DeleteSessionsExcept: %+v", list)
	}
	if list, _ := s.Sessions(ctx, "u2"); len(list) != 1 {
		t.Fatalf("u2 lost sessions: %+v", list)
	}
}

func TestDeleteExpired(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if _, err := s.CreateUser(ctx, newUser("u1", "fox", "")); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"old", "new"} {
		if err := s.CreateSession(ctx, "u1", sessionAt(id, t0.Add(time.Duration(i)*2*time.Hour)), []byte(id)); err != nil {
			t.Fatal(err)
		}
	}
	// "old" expires at t0+1h, "new" at t0+3h.
	if err := s.DeleteExpired(ctx, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.Sessions(ctx, "u1"); len(list) != 1 || list[0].ID != "new" {
		t.Fatalf("got %+v", list)
	}
}

func TestSetRole(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if _, err := s.CreateUser(ctx, newUser("u1", "fox", "")); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRole(ctx, "u1", foxauth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.UserByID(ctx, "u1"); u.Role != foxauth.RoleAdmin {
		t.Fatalf("role = %q", u.Role)
	}
	if err := s.SetRole(ctx, "nobody", foxauth.RoleAdmin); !errors.Is(err, foxauth.ErrNotFound) {
		t.Fatalf("unknown user: %v", err)
	}
}

// openDBWithoutForeignKeys is for a service whose DSN leaves foreign keys off, so that the cascade
// cannot be relied on.
func openDBWithoutForeignKeys(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "nofk.db")+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(0)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if got := queryInt(t, db, "PRAGMA foreign_keys"); got != 0 {
		t.Fatalf("foreign keys are on (%d): the test would prove nothing", got)
	}
	return db
}

func TestDeleteUserRemovesSessionsWithoutForeignKeys(t *testing.T) {
	db := openDBWithoutForeignKeys(t)
	s, err := sqlite.New(t.Context(), db, sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err := s.CreateUser(ctx, newUser("u1", "fox", "")); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, "u1", sessionAt("s1", t0), []byte("h")); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if n := queryInt(t, db, "SELECT COUNT(*) FROM auth_sessions"); n != 0 {
		t.Fatalf("%d sessions left", n)
	}
}
