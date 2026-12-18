package sqlite_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

// addEmailUser stores a user with the password hash "h1".
func addEmailUser(t *testing.T, s *sqlite.Store, id, email string, confirmed bool) {
	t.Helper()
	u := newUser(id, "", email)
	u.EmailConfirmed = confirmed
	u.PasswordHash = "h1"
	if _, err := s.CreateUser(t.Context(), u); err != nil {
		t.Fatal(err)
	}
}

func wantEmail(t *testing.T, s *sqlite.Store, id, email string, confirmed bool) {
	t.Helper()
	u, err := s.UserByID(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if u.Email != email || u.EmailConfirmed != confirmed {
		t.Errorf("%s has %q (confirmed %v), want %q (%v)", id, u.Email, u.EmailConfirmed, email, confirmed)
	}
}

func TestCreateResetTokenByEmail(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	exp := t0.Add(time.Hour)
	addEmailUser(t, s, "u1", "fox@example.com", true)
	addEmailUser(t, s, "u2", "unconfirmed@example.com", false)
	external := newUser("u3", "", "external@example.com")
	external.EmailConfirmed = true // but no password
	if _, err := s.CreateUser(ctx, external); err != nil {
		t.Fatal(err)
	}

	for _, email := range []string{"unconfirmed@example.com", "external@example.com", "nobody@example.com", ""} {
		if err := s.CreateResetTokenByEmail(ctx, []byte("x"+email), email, exp); !errors.Is(err, foxauth.ErrNotFound) {
			t.Errorf("%q: %v", email, err)
		}
	}

	for _, hash := range []string{"first", "second"} {
		if err := s.CreateResetTokenByEmail(ctx, []byte(hash), "fox@example.com", exp); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.TakeToken(ctx, "reset", []byte("first"), t0); !errors.Is(err, foxauth.ErrUsed) {
		t.Errorf("the older link still works: %v", err)
	}
	if id, _, err := s.TakeToken(ctx, "reset", []byte("second"), t0); err != nil || id != "u1" {
		t.Errorf("newest link: %q, %v", id, err)
	}
}

func TestConfirmEmail(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	addEmailUser(t, s, "u1", "old@example.com", true)
	_ = s.CreateToken(ctx, "reset", []byte("reset"), "u1", nil, t0.Add(time.Hour))
	if err := s.CreateEmailToken(ctx, []byte("c"), "u1", "h1", "new@example.com", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	wantEmail(t, s, "u1", "old@example.com", true) // nothing changes until it is confirmed

	if err := s.ConfirmEmail(ctx, []byte("unknown"), t0); !errors.Is(err, foxauth.ErrUsed) {
		t.Errorf("unknown: %v", err)
	}
	if err := s.ConfirmEmail(ctx, []byte("c"), t0.Add(time.Hour)); !errors.Is(err, foxauth.ErrUsed) {
		t.Errorf("expired: %v", err)
	}
	if err := s.ConfirmEmail(ctx, []byte("c"), t0); err != nil {
		t.Fatal(err)
	}
	wantEmail(t, s, "u1", "new@example.com", true)
	if err := s.ConfirmEmail(ctx, []byte("c"), t0); !errors.Is(err, foxauth.ErrUsed) {
		t.Errorf("used: %v", err)
	}
	if _, _, err := s.TakeToken(ctx, "reset", []byte("reset"), t0); !errors.Is(err, foxauth.ErrUsed) {
		t.Errorf("a reset link sent to the old address survived: %v", err)
	}
}

// Confirming the address an account already has changes no address, so the reset link stays.
func TestConfirmTheSameEmailKeepsResetLinks(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	addEmailUser(t, s, "u1", "fox@example.com", false)
	_ = s.CreateToken(ctx, "reset", []byte("reset"), "u1", nil, t0.Add(time.Hour))
	_ = s.CreateEmailToken(ctx, []byte("c"), "u1", "h1", "fox@example.com", t0.Add(time.Hour))
	if err := s.ConfirmEmail(ctx, []byte("c"), t0); err != nil {
		t.Fatal(err)
	}
	wantEmail(t, s, "u1", "fox@example.com", true)
	if _, _, err := s.TakeToken(ctx, "reset", []byte("reset"), t0); err != nil {
		t.Errorf("reset link: %v", err)
	}
}

func TestConfirmEmailTakenMeanwhile(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	addEmailUser(t, s, "u1", "old@example.com", true)
	_ = s.CreateToken(ctx, "reset", []byte("reset"), "u1", nil, t0.Add(time.Hour))
	_ = s.CreateEmailToken(ctx, []byte("c"), "u1", "h1", "new@example.com", t0.Add(time.Hour))
	addEmailUser(t, s, "u2", "new@example.com", true)
	if err := s.ConfirmEmail(ctx, []byte("c"), t0); !errors.Is(err, foxauth.ErrEmailTaken) {
		t.Fatalf("got %v", err)
	}
	wantEmail(t, s, "u1", "old@example.com", true)
	if _, _, err := s.TakeToken(ctx, "reset", []byte("reset"), t0); err != nil {
		t.Errorf("a refused change removed the reset link: %v", err)
	}
}

// A confirm token without a user is a registration that waits; ConfirmEmail leaves it alone.
func TestConfirmEmailLeavesPendingRegistrations(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	_ = s.CreateToken(ctx, "confirm", []byte("p"), "", []byte("{}"), t0.Add(time.Hour))
	if err := s.ConfirmEmail(ctx, []byte("p"), t0); !errors.Is(err, foxauth.ErrUsed) {
		t.Fatalf("got %v", err)
	}
	if _, _, err := s.TakeToken(ctx, "confirm", []byte("p"), t0); err != nil {
		t.Errorf("the token is gone: %v", err)
	}
}

// The password was checked before the token is made. If it changed in between, whoever asked no
// longer knows it, and the request dies with it.
func TestCreateEmailTokenNeedsTheCheckedPassword(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	addEmailUser(t, s, "u1", "old@example.com", true)
	_ = s.CreateEmailToken(ctx, []byte("first"), "u1", "h1", "first@example.com", t0.Add(time.Hour))
	for id, hash := range map[string]string{"u1": "stale", "nobody": "h1"} {
		if err := s.CreateEmailToken(ctx, []byte("second"), id, hash, "x@example.com", t0.Add(time.Hour)); !errors.Is(err, foxauth.ErrNotFound) {
			t.Errorf("%s: %v", id, err)
		}
	}
	// The refusals did not replace the earlier token; a good request does.
	if err := s.CreateEmailToken(ctx, []byte("third"), "u1", "h1", "third@example.com", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmEmail(ctx, []byte("first"), t0); !errors.Is(err, foxauth.ErrUsed) {
		t.Errorf("the older request still works: %v", err)
	}
	if err := s.ConfirmEmail(ctx, []byte("third"), t0); err != nil {
		t.Error(err)
	}
	wantEmail(t, s, "u1", "third@example.com", true)
}

func TestSetEmail(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	addEmailUser(t, s, "u1", "old@example.com", true)
	addEmailUser(t, s, "u2", "taken@example.com", true)

	if err := s.SetEmail(ctx, "u1", "stale", "new@example.com"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("stale password: %v", err)
	}
	if err := s.SetEmail(ctx, "u1", "h1", "taken@example.com"); !errors.Is(err, foxauth.ErrEmailTaken) {
		t.Errorf("taken: %v", err)
	}
	// The same address again does not lose its confirmation.
	if err := s.SetEmail(ctx, "u1", "h1", "old@example.com"); err != nil {
		t.Fatal(err)
	}
	wantEmail(t, s, "u1", "old@example.com", true)

	_ = s.CreateToken(ctx, "reset", []byte("reset"), "u1", nil, t0.Add(time.Hour))
	_ = s.CreateEmailToken(ctx, []byte("c"), "u1", "h1", "pending@example.com", t0.Add(time.Hour))
	if err := s.SetEmail(ctx, "u1", "h1", "new@example.com"); err != nil {
		t.Fatal(err)
	}
	wantEmail(t, s, "u1", "new@example.com", false)
	for kind, hash := range map[string]string{"reset": "reset", "confirm": "c"} {
		if _, _, err := s.TakeToken(ctx, kind, []byte(hash), t0); !errors.Is(err, foxauth.ErrUsed) {
			t.Errorf("the %s link survived: %v", kind, err)
		}
	}

	// Clearing, for two accounts: "no address" is not a value they compete for.
	for _, id := range []string{"u1", "u2"} {
		if err := s.SetEmail(ctx, id, "h1", ""); err != nil {
			t.Fatal(err)
		}
		wantEmail(t, s, id, "", false)
	}
}

// A confirmation runs together with requests for a reset link to the old address. Whatever the
// order, no such link may be left once the address has changed, and nothing may fail for the lock.
func TestEmailRaces(t *testing.T) {
	for name, extra := range map[string]string{"immediate": "&_txlock=immediate", "deferred": ""} {
		t.Run(name, func(t *testing.T) {
			db := openDBWith(t, extra)
			s, err := sqlite.New(t.Context(), db, sqlite.Options{})
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			addEmailUser(t, s, "u1", "a@example.com", true)
			exp := t0.Add(time.Hour)
			addresses := []string{"a@example.com", "b@example.com"}
			for round := range 40 {
				from, to := addresses[round%2], addresses[(round+1)%2]
				if err := s.CreateEmailToken(ctx, []byte("c"), "u1", "h1", to, exp); err != nil {
					t.Fatal(err)
				}
				var wg sync.WaitGroup
				wg.Go(func() {
					if err := s.ConfirmEmail(ctx, []byte("c"), t0); err != nil {
						t.Errorf("confirm: %v", err)
					}
				})
				for _, hash := range []string{"r1", "r2"} {
					wg.Go(func() {
						if err := s.CreateResetTokenByEmail(ctx, []byte(hash), from, exp); err != nil && !errors.Is(err, foxauth.ErrNotFound) {
							t.Errorf("reset token: %v", err)
						}
					})
				}
				wg.Wait()
				wantEmail(t, s, "u1", to, true)
				if n := queryInt(t, db, `SELECT COUNT(*) FROM auth_tokens`); n != 0 {
					t.Fatalf("round %d: %d links of the old address are alive", round, n)
				}
			}
		})
	}
}

// Over the letter limit no token is made, but the one for another address goes.
func TestDropOtherEmailTokens(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	exp := t0.Add(time.Hour)
	addEmailUser(t, s, "u1", "old@example.com", true)
	addEmailUser(t, s, "u2", "cat@example.com", true)
	_ = s.CreateEmailToken(ctx, []byte("c1"), "u1", "h1", "new@example.com", exp)
	_ = s.CreateEmailToken(ctx, []byte("c2"), "u2", "h1", "cat2@example.com", exp)
	_ = s.CreateToken(ctx, "reset", []byte("r"), "u1", nil, exp)

	if err := s.DropOtherEmailTokens(ctx, "u1", "new@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmEmail(ctx, []byte("c1"), t0); err != nil {
		t.Fatalf("the token for the same address: %v", err)
	}
	_ = s.CreateEmailToken(ctx, []byte("c3"), "u1", "h1", "newer@example.com", exp)
	_ = s.CreateToken(ctx, "reset", []byte("r"), "u1", nil, exp)
	if err := s.DropOtherEmailTokens(ctx, "u1", "new@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmEmail(ctx, []byte("c3"), t0); !errors.Is(err, foxauth.ErrUsed) {
		t.Errorf("the token for another address: %v", err)
	}
	if err := s.ConfirmEmail(ctx, []byte("c2"), t0); err != nil {
		t.Errorf("another user's token: %v", err)
	}
	if _, _, err := s.TakeToken(ctx, "reset", []byte("r"), t0); err != nil {
		t.Errorf("a token of another kind: %v", err)
	}
}

// Whoever proves an address gets it from an account that never did. That account keeps the rest.
func TestConfirmedAddressWins(t *testing.T) {
	confirmed := newUser("u2", "cat", "shared@example.com")
	confirmed.EmailConfirmed = true
	for name, take := range map[string]func(*sqlite.Store) error{
		"change of address": func(s *sqlite.Store) error {
			addEmailUser(t, s, "u2", "cat@example.com", true)
			if err := s.CreateEmailToken(t.Context(), []byte("c"), "u2", "h1", "shared@example.com", t0.Add(time.Hour)); err != nil {
				return err
			}
			return s.ConfirmEmail(t.Context(), []byte("c"), t0)
		},
		"CreateUser": func(s *sqlite.Store) error { _, err := s.CreateUser(t.Context(), confirmed); return err },
		"Register": func(s *sqlite.Store) error {
			_, err := s.Register(t.Context(), confirmed, nil, foxauth.SignInWays{})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, holderConfirmed := range []bool{false, true} {
				s := newStore(t)
				addEmailUser(t, s, "u1", "shared@example.com", holderConfirmed)
				if err := s.CreateSession(t.Context(), "u1", sessionAt("s1", t0), []byte("t")); err != nil {
					t.Fatal(err)
				}
				err := take(s)
				if holderConfirmed {
					if !errors.Is(err, foxauth.ErrEmailTaken) {
						t.Errorf("a confirmed holder: %v", err)
					}
					wantEmail(t, s, "u1", "shared@example.com", true)
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				wantEmail(t, s, "u2", "shared@example.com", true)
				wantEmail(t, s, "u1", "", false)
				if h, _ := s.PasswordHash(t.Context(), "u1"); h != "h1" {
					t.Errorf("the other account's password hash = %q", h)
				}
				if list, _ := s.Sessions(t.Context(), "u1"); len(list) != 1 {
					t.Errorf("the other account's sessions: %+v", list)
				}
			}
		})
	}
}

// An account that is not created after all takes nothing from anybody, and an address that is
// not confirmed displaces nobody.
func TestOnlyASuccessfulConfirmationMovesAnAddress(t *testing.T) {
	s := newStore(t)
	addEmailUser(t, s, "u1", "shared@example.com", false)
	if _, err := s.CreateUser(t.Context(), newUser("u2", "cat", "")); err != nil {
		t.Fatal(err)
	}
	sameName := newUser("u3", "cat", "shared@example.com")
	sameName.EmailConfirmed = true
	if _, err := s.CreateUser(t.Context(), sameName); !errors.Is(err, foxauth.ErrUsernameTaken) {
		t.Errorf("CreateUser: %v", err)
	}
	if _, err := s.Register(t.Context(), sameName, nil, foxauth.SignInWays{}); !errors.Is(err, foxauth.ErrUsernameTaken) {
		t.Errorf("Register: %v", err)
	}
	if _, err := s.CreateUser(t.Context(), newUser("u4", "dog", "shared@example.com")); !errors.Is(err, foxauth.ErrEmailTaken) {
		t.Errorf("unconfirmed: %v", err)
	}
	wantEmail(t, s, "u1", "shared@example.com", false)
}
