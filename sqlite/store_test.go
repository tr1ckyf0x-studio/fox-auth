package sqlite_test

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	return openDBWith(t, "&_txlock=immediate")
}

func openDBWith(t *testing.T, extra string) *sql.DB {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "test.db") +
		"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)" + extra
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func newStore(t *testing.T) *sqlite.Store {
	t.Helper()
	s, err := sqlite.New(t.Context(), openDB(t), sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustExec(t *testing.T, db *sql.DB, query string) {
	t.Helper()
	if _, err := db.Exec(query); err != nil {
		t.Fatal(err)
	}
}

func queryInt(t *testing.T, db *sql.DB, query string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func newUser(id, username, email string) foxauth.NewUser {
	return foxauth.NewUser{
		User: foxauth.User{
			ID: id, Username: username, Email: email, DisplayName: "Name " + id,
			Role: foxauth.RoleUser, CreatedAt: time.Unix(1_700_000_000, 0),
		},
	}
}

func TestMigrationsLeaveUserVersionAlone(t *testing.T) {
	db := openDB(t)
	mustExec(t, db, "PRAGMA user_version = 7")
	for range 2 { // the second run must change nothing
		if _, err := sqlite.New(t.Context(), db, sqlite.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	if got := queryInt(t, db, "PRAGMA user_version"); got != 7 {
		t.Fatalf("user_version = %d, want 7", got)
	}
	if got := queryInt(t, db, "SELECT MAX(version) FROM auth_schema"); got != 6 {
		t.Fatalf("auth_schema version = %d, want 6", got)
	}
}

func TestCreateAndFindUser(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	in := newUser("u1", "fox", "fox@example.com")
	in.PasswordHash = "hash"
	in.EmailConfirmed = true
	created, err := s.CreateUser(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	want := in.User
	want.HasPassword = true
	if created != want {
		t.Fatalf("created = %+v, want %+v", created, want)
	}

	for name, find := range map[string]func() (foxauth.User, error){
		"id":       func() (foxauth.User, error) { return s.UserByID(ctx, "u1") },
		"username": func() (foxauth.User, error) { return s.UserByUsername(ctx, "fox") },
		"email":    func() (foxauth.User, error) { return s.UserByEmail(ctx, "fox@example.com") },
	} {
		got, err := find()
		if err != nil || got != want {
			t.Errorf("by %s: %+v, %v", name, got, err)
		}
	}
	if h, err := s.PasswordHash(ctx, "u1"); err != nil || h != "hash" {
		t.Errorf("PasswordHash = %q, %v", h, err)
	}
}

func TestUserWithoutPassword(t *testing.T) {
	s := newStore(t)
	u, err := s.CreateUser(t.Context(), newUser("u1", "fox", ""))
	if err != nil || u.HasPassword {
		t.Fatalf("user = %+v, err = %v", u, err)
	}
	if h, err := s.PasswordHash(t.Context(), "u1"); err != nil || h != "" {
		t.Errorf("PasswordHash = %q, %v", h, err)
	}
}

func TestUsernameAndEmailUnique(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if _, err := s.CreateUser(ctx, newUser("u1", "fox", "fox@example.com")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(ctx, newUser("u2", "fox", "")); !errors.Is(err, foxauth.ErrTaken) {
		t.Errorf("same username: %v, want ErrTaken", err)
	}
	if _, err := s.CreateUser(ctx, newUser("u3", "", "fox@example.com")); !errors.Is(err, foxauth.ErrTaken) {
		t.Errorf("same email: %v, want ErrTaken", err)
	}
	if _, err := s.CreateUser(ctx, newUser("u1", "other", "")); err == nil || errors.Is(err, foxauth.ErrTaken) {
		t.Errorf("same id: %v, want a plain error", err)
	}

	// Empty values are "not set", so any number of accounts may share them.
	for _, id := range []string{"e1", "e2"} {
		if _, err := s.CreateUser(ctx, newUser(id, "name-"+id, "")); err != nil {
			t.Errorf("empty email, %s: %v", id, err)
		}
	}
	for _, id := range []string{"n1", "n2"} {
		if _, err := s.CreateUser(ctx, newUser(id, "", id+"@example.com")); err != nil {
			t.Errorf("empty username, %s: %v", id, err)
		}
	}
}

func TestUserNotFound(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if _, err := s.UserByID(ctx, "nope"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("UserByID: %v", err)
	}
	if _, err := s.UserByUsername(ctx, "nope"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("UserByUsername: %v", err)
	}
	if _, err := s.UserByEmail(ctx, "nope@example.com"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("UserByEmail: %v", err)
	}
	if _, err := s.PasswordHash(ctx, "nope"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("PasswordHash: %v", err)
	}
	// An empty value must not match accounts that merely left it unset.
	if _, err := s.CreateUser(ctx, newUser("u1", "fox", "")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserByEmail(ctx, ""); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("UserByEmail(\"\"): %v", err)
	}
}

func TestDeleteUser(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if _, err := s.CreateUser(ctx, newUser("u1", "fox", "")); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserByID(ctx, "u1"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
	if err := s.DeleteUser(ctx, "u1"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	// The name is free again.
	if _, err := s.CreateUser(ctx, newUser("u2", "fox", "")); err != nil {
		t.Errorf("reuse of the name: %v", err)
	}
}

func TestUsersAndCountAdmins(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if n, err := s.CountAdmins(ctx); err != nil || n != 0 {
		t.Fatalf("empty: %d, %v", n, err)
	}
	second, first := newUser("b", "second", ""), newUser("a", "first", "")
	second.CreatedAt = time.Unix(2_000, 0)
	first.CreatedAt = time.Unix(1_000, 0)
	first.Role = foxauth.RoleAdmin
	for _, u := range []foxauth.NewUser{second, first} {
		if _, err := s.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	users, err := s.Users(ctx)
	if err != nil || len(users) != 2 || users[0].ID != "a" || users[1].ID != "b" {
		t.Fatalf("Users = %+v, %v; want oldest first", users, err)
	}
	if n, err := s.CountAdmins(ctx); err != nil || n != 1 {
		t.Errorf("CountAdmins = %d, %v", n, err)
	}
}

// The store must not rely on the service's DSN asking for immediate transactions.
func TestConcurrentSameUsernameWithoutImmediateTx(t *testing.T) {
	s, err := sqlite.New(t.Context(), openDBWith(t, ""), sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	const workers = 8
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = s.CreateUser(t.Context(), newUser(fmt.Sprintf("u%d", i), "fox", ""))
		}()
	}
	wg.Wait()

	var created int
	for _, err := range errs {
		switch {
		case err == nil:
			created++
		case !errors.Is(err, foxauth.ErrTaken):
			t.Errorf("unexpected error: %v", err)
		}
	}
	if created != 1 {
		t.Errorf("%d creations succeeded, want exactly 1", created)
	}
}

func TestReplacePasswordHash(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	in := newUser("u1", "fox", "")
	in.PasswordHash = "old"
	if _, err := s.CreateUser(ctx, in); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplacePasswordHash(ctx, "u1", "old", "new"); err != nil {
		t.Fatal(err)
	}
	// The password was changed meanwhile: the stale replacement must not win.
	if err := s.ReplacePasswordHash(ctx, "u1", "old", "stale"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("stale replace: %v", err)
	}
	if h, _ := s.PasswordHash(ctx, "u1"); h != "new" {
		t.Errorf("PasswordHash = %q", h)
	}
}

// Whatever is not exactly "user" or "admin" would be an account nobody can manage.
func TestUnknownRolesAndEmptyIDsAreRefused(t *testing.T) {
	db := openDB(t)
	s, err := sqlite.New(t.Context(), db, sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	addAdmin(t, s, "a1", "boss")
	if _, err := s.CreateUser(ctx, newUser("u1", "fox", "")); err != nil {
		t.Fatal(err)
	}
	create := func(n foxauth.NewUser) error { _, err := s.CreateUser(ctx, n); return err }
	register := func(n foxauth.NewUser) error {
		_, err := s.Register(ctx, n, nil, foxauth.SignInWays{})
		return err
	}
	for _, role := range []foxauth.Role{"", "Admin", "root"} {
		n := newUser("u2", "cat", "")
		n.Role = role
		for name, err := range map[string]error{
			"CreateUser": create(n), "Register": register(n),
			"SetRole": s.SetRole(ctx, "u1", role), "SyncRole": s.SyncRole(ctx, "u1", role),
		} {
			if err == nil {
				t.Errorf("%s took the role %q", name, role)
			}
		}
	}
	for name, err := range map[string]error{
		"CreateUser": create(newUser("", "cat", "")), "Register": register(newUser("", "dog", "")),
	} {
		if err == nil {
			t.Errorf("%s took an empty id", name)
		}
	}
	if n := queryInt(t, db, `SELECT COUNT(*) FROM auth_users`); n != 2 {
		t.Errorf("%d users, want 2", n)
	}
	if u, err := s.UserByID(ctx, "u1"); err != nil || u.Role != foxauth.RoleUser {
		t.Errorf("user = %+v, %v", u, err)
	}
}
