package sqlite_test

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

// addHashUser stores a user whose password hash is "h1".
func addHashUser(t *testing.T, s *sqlite.Store, id string) {
	t.Helper()
	u := newUser(id, "name-"+id, "")
	u.PasswordHash = "h1"
	if _, err := s.CreateUser(t.Context(), u); err != nil {
		t.Fatal(err)
	}
}

// passkey is one whose credential id is "c-" and its own id.
func passkey(id string) foxauth.StoredPasskey {
	return foxauth.StoredPasskey{
		Passkey:      foxauth.Passkey{ID: id, Name: "Key " + id, CreatedAt: t0},
		CredentialID: []byte("c-" + id), Credential: []byte(`{"of":"` + id + `"}`),
	}
}

func addPasskey(t *testing.T, s *sqlite.Store, userID, id string) {
	t.Helper()
	if err := s.AddPasskey(t.Context(), userID, "h1", passkey(id)); err != nil {
		t.Fatal(err)
	}
}

func countPasskeys(t *testing.T, s *sqlite.Store, userID string) int {
	t.Helper()
	list, err := s.Passkeys(t.Context(), userID)
	if err != nil {
		t.Fatal(err)
	}
	return len(list)
}

func TestPasskeyRoundTrip(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	addHashUser(t, s, "u1")
	addHashUser(t, s, "u2")
	second, first := passkey("b"), passkey("a")
	second.CreatedAt = t0.Add(time.Minute)
	for _, p := range []foxauth.StoredPasskey{second, first} {
		if err := s.AddPasskey(ctx, "u1", "h1", p); err != nil {
			t.Fatal(err)
		}
	}

	list, err := s.Passkeys(ctx, "u1")
	if err != nil || len(list) != 2 || list[0] != first.Passkey || list[1] != second.Passkey {
		t.Fatalf("Passkeys = %+v, %v; want oldest first, never used", list, err)
	}
	if n := countPasskeys(t, s, "u2"); n != 0 {
		t.Errorf("%d passkeys of another user", n)
	}

	used := t0.Add(time.Hour)
	if err := s.UpdatePasskey(ctx, "a", []byte(`{"new":1}`), used); err != nil {
		t.Fatal(err)
	}
	stored, err := s.PasskeyCredentials(ctx, "u1")
	if err != nil || len(stored) != 2 {
		t.Fatalf("PasskeyCredentials = %+v, %v", stored, err)
	}
	if p := stored[0]; p.ID != "a" || string(p.CredentialID) != "c-a" || string(p.Credential) != `{"new":1}` || !p.LastUsed.Equal(used) {
		t.Errorf("updated passkey = %+v", p)
	}
	if p := stored[1]; !bytes.Equal(p.Credential, second.Credential) || !p.LastUsed.IsZero() {
		t.Errorf("the other passkey = %+v", p)
	}
	if err := s.UpdatePasskey(ctx, "nope", nil, used); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("update of an unknown passkey: %v", err)
	}
}

func TestDeletePasskeyIsOwnOnly(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	addHashUser(t, s, "u1")
	addHashUser(t, s, "u2")
	addPasskey(t, s, "u1", "a")
	if err := s.DeletePasskey(ctx, "u2", "a"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Fatalf("foreign delete: %v", err)
	}
	if err := s.DeletePasskey(ctx, "u1", "a"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePasskey(ctx, "u1", "a"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
}

func TestAddPasskeyRefuses(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	addHashUser(t, s, "u1")
	addHashUser(t, s, "u2")
	addPasskey(t, s, "u1", "a")

	if err := s.AddPasskey(ctx, "u1", "old hash", passkey("b")); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("password changed meanwhile: %v", err)
	}
	if err := s.AddPasskey(ctx, "nobody", "h1", passkey("b")); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
	same := passkey("b")
	same.CredentialID = passkey("a").CredentialID
	for _, user := range []string{"u1", "u2"} { // a credential belongs to one account
		if err := s.AddPasskey(ctx, user, "h1", same); !errors.Is(err, foxauth.ErrTaken) {
			t.Errorf("known credential for %s: %v", user, err)
		}
	}
	if err := s.AddPasskey(ctx, "u1", "h1", func() foxauth.StoredPasskey {
		p := passkey("a")
		p.CredentialID = []byte("new")
		return p
	}()); err == nil || errors.Is(err, foxauth.ErrTaken) {
		t.Errorf("same id: %v, want a plain error", err)
	}
	if n := countPasskeys(t, s, "u1"); n != 1 {
		t.Errorf("%d passkeys, want 1", n)
	}
}

// The count is part of the insert, so parallel registrations cannot pass the limit together.
func TestPasskeyLimitHoldsInParallel(t *testing.T) {
	for name, extra := range map[string]string{"immediate": "&_txlock=immediate", "deferred": ""} {
		t.Run(name, func(t *testing.T) {
			s, err := sqlite.New(t.Context(), openDBWith(t, extra), sqlite.Options{})
			if err != nil {
				t.Fatal(err)
			}
			addHashUser(t, s, "u1")
			addHashUser(t, s, "u2")
			errs := make([]error, foxauth.MaxPasskeys+8)
			var wg sync.WaitGroup
			for i := range errs {
				wg.Go(func() { errs[i] = s.AddPasskey(t.Context(), "u1", "h1", passkey(fmt.Sprintf("p%d", i))) })
			}
			wg.Wait()
			refused := 0
			for _, err := range errs {
				if errors.Is(err, foxauth.ErrTooManyPasskeys) {
					refused++
				} else if err != nil {
					t.Error(err)
				}
			}
			if refused != 8 || countPasskeys(t, s, "u1") != foxauth.MaxPasskeys {
				t.Errorf("%d refused, %d stored", refused, countPasskeys(t, s, "u1"))
			}
			addPasskey(t, s, "u2", "other") // each account has its own limit
		})
	}
}

func TestCreatePasskeySession(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	addHashUser(t, s, "u1")
	addHashUser(t, s, "u2")
	addPasskey(t, s, "u1", "a")

	if err := s.CreatePasskeySession(ctx, "u1", sessionAt("s1", t0), []byte("t1"), "a"); err != nil {
		t.Fatal(err)
	}
	if sess, user, err := s.SessionUser(ctx, []byte("t1")); err != nil || sess != sessionAt("s1", t0) || user.ID != "u1" {
		t.Fatalf("session = %+v of %q, %v", sess, user.ID, err)
	}
	if err := s.CreatePasskeySession(ctx, "u2", sessionAt("s2", t0), []byte("t2"), "a"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("another user's passkey: %v", err)
	}
	if err := s.DeletePasskey(ctx, "u1", "a"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreatePasskeySession(ctx, "u1", sessionAt("s3", t0), []byte("t3"), "a"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("deleted passkey: %v", err)
	}
	if list, _ := s.Sessions(ctx, "u1"); len(list) != 1 {
		t.Errorf("%d sessions, want only the first", len(list))
	}
}

// A reset takes back a stolen account, so it ends the passkeys the thief may have added. An
// ordinary change of the password keeps them.
func TestOnlyAResetRemovesPasskeys(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	addHashUser(t, s, "u1")
	addHashUser(t, s, "u2")
	addPasskey(t, s, "u1", "a")
	addPasskey(t, s, "u2", "b")

	if err := s.ChangePassword(ctx, "u1", "h1", "h2", ""); err != nil {
		t.Fatal(err)
	}
	if n := countPasskeys(t, s, "u1"); n != 1 {
		t.Fatalf("%d passkeys after a change of the password, want 1", n)
	}
	if err := s.ChangePassword(ctx, "u1", "", "h3", ""); err != nil {
		t.Fatal(err)
	}
	if n := countPasskeys(t, s, "u1"); n != 0 {
		t.Errorf("%d passkeys after a reset", n)
	}
	if n := countPasskeys(t, s, "u2"); n != 1 {
		t.Error("a reset removed another user's passkey")
	}
}

func TestDeleteUserRemovesPasskeysWithoutForeignKeys(t *testing.T) {
	db := openDBWithoutForeignKeys(t)
	s, err := sqlite.New(t.Context(), db, sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	addHashUser(t, s, "u1")
	addPasskey(t, s, "u1", "a")
	if err := s.DeleteUser(t.Context(), "u1"); err != nil {
		t.Fatal(err)
	}
	if n := queryInt(t, db, "SELECT COUNT(*) FROM auth_passkeys"); n != 0 {
		t.Errorf("%d passkeys left", n)
	}
}
