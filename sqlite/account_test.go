package sqlite_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

func addAdmin(t *testing.T, s *sqlite.Store, id, username string) {
	t.Helper()
	u := newUser(id, username, "")
	u.Role = foxauth.RoleAdmin
	if _, err := s.CreateUser(t.Context(), u); err != nil {
		t.Fatal(err)
	}
}

func TestChangePassword(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	in := newUser("u1", "fox", "")
	in.PasswordHash = "old"
	if _, err := s.CreateUser(ctx, in); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"keep", "other1", "other2"} {
		if err := s.CreateSession(ctx, "u1", sessionAt(id, t0), []byte(id)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreateUser(ctx, newUser("u2", "cat", "")); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, "u2", sessionAt("cat-session", t0), []byte("c")); err != nil {
		t.Fatal(err)
	}

	if err := s.ChangePassword(ctx, "u1", "new", "keep"); err != nil {
		t.Fatal(err)
	}
	if h, _ := s.PasswordHash(ctx, "u1"); h != "new" {
		t.Errorf("hash = %q", h)
	}
	if list, _ := s.Sessions(ctx, "u1"); len(list) != 1 || list[0].ID != "keep" {
		t.Errorf("sessions left: %+v", list)
	}
	if list, _ := s.Sessions(ctx, "u2"); len(list) != 1 {
		t.Errorf("another user's sessions were touched: %+v", list)
	}

	// An empty id keeps nothing.
	if err := s.ChangePassword(ctx, "u1", "newer", ""); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.Sessions(ctx, "u1"); len(list) != 0 {
		t.Errorf("sessions left: %+v", list)
	}
}

func TestChangePasswordUnknownUserEndsNothing(t *testing.T) {
	s := newStore(t)
	if err := s.ChangePassword(t.Context(), "nobody", "x", ""); !errors.Is(err, foxauth.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestTokenIsSingleUse(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if err := s.CreateToken(ctx, "reset", []byte("h"), "u1", []byte("payload"), t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Wrong kind, wrong hash: not found, and the token is not spent.
	if _, _, err := s.TakeToken(ctx, "confirm", []byte("h"), t0); !errors.Is(err, foxauth.ErrUsed) {
		t.Errorf("wrong kind: %v", err)
	}
	if _, _, err := s.TakeToken(ctx, "reset", []byte("x"), t0); !errors.Is(err, foxauth.ErrUsed) {
		t.Errorf("wrong hash: %v", err)
	}
	user, data, err := s.TakeToken(ctx, "reset", []byte("h"), t0)
	if err != nil || user != "u1" || string(data) != "payload" {
		t.Fatalf("got %q, %q, %v", user, data, err)
	}
	if _, _, err := s.TakeToken(ctx, "reset", []byte("h"), t0); !errors.Is(err, foxauth.ErrUsed) {
		t.Errorf("second use: %v", err)
	}
}

func TestTokenExpires(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if err := s.CreateToken(ctx, "reset", []byte("h"), "u1", nil, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.TakeToken(ctx, "reset", []byte("h"), t0.Add(time.Hour)); !errors.Is(err, foxauth.ErrUsed) {
		t.Fatalf("at the deadline: %v", err)
	}
	if err := s.CreateToken(ctx, "reset", []byte("h2"), "u2", nil, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if user, data, err := s.TakeToken(ctx, "reset", []byte("h2"), t0.Add(time.Hour-time.Second)); err != nil || user != "u2" || data != nil {
		t.Fatalf("just before: %q, %v, %v", user, data, err)
	}
}

func TestNewTokenReplacesTheUsersOlderOfTheSameKind(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	exp := t0.Add(time.Hour)
	for _, c := range []struct{ kind, hash, user string }{
		{"reset", "old", "u1"}, {"confirm", "confirm", "u1"}, {"reset", "other-user", "u2"},
		{"flow", "f1", ""}, {"flow", "f2", ""},
	} {
		if err := s.CreateToken(ctx, c.kind, []byte(c.hash), c.user, nil, exp); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreateToken(ctx, "reset", []byte("new"), "u1", nil, exp); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		kind, hash string
		alive      bool
	}{
		{"reset", "old", false}, {"reset", "new", true}, {"confirm", "confirm", true},
		{"reset", "other-user", true}, {"flow", "f1", true}, {"flow", "f2", true},
	} {
		_, _, err := s.TakeToken(ctx, c.kind, []byte(c.hash), t0)
		if (err == nil) != c.alive {
			t.Errorf("%s/%s: alive = %v, got %v", c.kind, c.hash, c.alive, err)
		}
	}
}

func TestTokenRace(t *testing.T) {
	for name, extra := range map[string]string{"immediate": "&_txlock=immediate", "deferred": ""} {
		t.Run(name, func(t *testing.T) {
			s, err := sqlite.New(t.Context(), openDBWith(t, extra), sqlite.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.CreateToken(t.Context(), "reset", []byte("h"), "u1", nil, t0.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			var mu sync.Mutex
			won := 0
			for range 8 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if _, _, err := s.TakeToken(t.Context(), "reset", []byte("h"), t0); err == nil {
						mu.Lock()
						won++
						mu.Unlock()
					}
				}()
			}
			wg.Wait()
			if won != 1 {
				t.Fatalf("%d winners, want 1", won)
			}
		})
	}
}

func TestDeleteExpiredCoversTokens(t *testing.T) {
	db := openDB(t)
	s, err := sqlite.New(t.Context(), db, sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	_ = s.CreateToken(ctx, "reset", []byte("short"), "u1", nil, t0.Add(time.Hour))
	_ = s.CreateToken(ctx, "reset", []byte("long"), "u2", nil, t0.Add(48*time.Hour))
	if err := s.DeleteExpired(ctx, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := queryInt(t, db, "SELECT COUNT(*) FROM auth_tokens"); n != 1 {
		t.Fatalf("%d tokens left, want 1", n)
	}
}

func TestLastAdminStays(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	addAdmin(t, s, "a1", "boss")
	if _, err := s.CreateUser(ctx, newUser("u1", "fox", "")); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, "a1", sessionAt("s1", t0), []byte("h")); err != nil {
		t.Fatal(err)
	}

	if err := s.SetRole(ctx, "a1", foxauth.RoleUser); !errors.Is(err, foxauth.ErrLastAdmin) {
		t.Errorf("demote: %v", err)
	}
	if err := s.DeleteUser(ctx, "a1"); !errors.Is(err, foxauth.ErrLastAdmin) {
		t.Errorf("delete: %v", err)
	}
	// A refused delete leaves the sessions alone.
	if list, _ := s.Sessions(ctx, "a1"); len(list) != 1 {
		t.Errorf("sessions: %+v", list)
	}
	// Plain users are not protected, and promoting is not a demotion.
	if err := s.SetRole(ctx, "u1", foxauth.RoleUser); err != nil {
		t.Errorf("user to user: %v", err)
	}
	if err := s.SetRole(ctx, "u1", foxauth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRole(ctx, "a1", foxauth.RoleUser); err != nil {
		t.Errorf("demote with a second admin: %v", err)
	}
	if err := s.DeleteUser(ctx, "nobody"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
	if err := s.SetRole(ctx, "nobody", foxauth.RoleUser); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
}

// Two admins demoting each other at the same moment must leave one admin, in either
// transaction mode: the check and the change are one statement.
func TestAdminsCannotDemoteEachOther(t *testing.T) {
	for name, extra := range map[string]string{"immediate": "&_txlock=immediate", "deferred": ""} {
		t.Run(name, func(t *testing.T) {
			for round := range 20 {
				s, err := sqlite.New(t.Context(), openDBWith(t, extra), sqlite.Options{})
				if err != nil {
					t.Fatal(err)
				}
				addAdmin(t, s, "a", "alice")
				addAdmin(t, s, "b", "bob")
				var wg sync.WaitGroup
				for _, id := range []string{"a", "b"} {
					wg.Add(1)
					go func() {
						defer wg.Done()
						_ = s.SetRole(t.Context(), id, foxauth.RoleUser)
					}()
				}
				wg.Wait()
				if n, _ := s.CountAdmins(t.Context()); n != 1 {
					t.Fatalf("round %d: %d admins, want 1", round, n)
				}
			}
		})
	}
}

func TestAdminsCannotDeleteEachOther(t *testing.T) {
	for name, extra := range map[string]string{"immediate": "&_txlock=immediate", "deferred": ""} {
		t.Run(name, func(t *testing.T) {
			s, err := sqlite.New(t.Context(), openDBWith(t, extra), sqlite.Options{})
			if err != nil {
				t.Fatal(err)
			}
			for i := range 6 {
				addAdmin(t, s, fmt.Sprint("a", i), fmt.Sprint("admin", i))
			}
			var wg sync.WaitGroup
			for i := range 6 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_ = s.DeleteUser(t.Context(), fmt.Sprint("a", i))
				}()
			}
			wg.Wait()
			if n, _ := s.CountAdmins(t.Context()); n != 1 {
				t.Fatalf("%d admins, want 1", n)
			}
		})
	}
}

func TestSyncRoleIsNotGuarded(t *testing.T) {
	s := newStore(t)
	addAdmin(t, s, "a1", "boss")
	if err := s.SyncRole(t.Context(), "a1", foxauth.RoleUser); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountAdmins(t.Context()); n != 0 {
		t.Fatalf("%d admins", n)
	}
	if err := s.SyncRole(t.Context(), "nobody", foxauth.RoleUser); !errors.Is(err, foxauth.ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
}

func TestDeleteUserRemovesItsTokens(t *testing.T) {
	db := openDB(t)
	s, err := sqlite.New(t.Context(), db, sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err := s.CreateUser(ctx, newUser("u1", "fox", "")); err != nil {
		t.Fatal(err)
	}
	_ = s.CreateToken(ctx, "reset", []byte("a"), "u1", nil, t0.Add(time.Hour))
	_ = s.CreateToken(ctx, "flow", []byte("b"), "", nil, t0.Add(time.Hour))
	if err := s.DeleteUser(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if n := queryInt(t, db, "SELECT COUNT(*) FROM auth_tokens"); n != 1 {
		t.Fatalf("%d tokens left, want only the flow one", n)
	}
}
