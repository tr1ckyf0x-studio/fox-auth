package sqlite_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

var (
	day0  = time.Unix(1_800_000_000, 0)
	hashA = []byte("hash-a")
)

func newInvite(id string, expires time.Time) foxauth.Invite {
	return foxauth.Invite{ID: id, Role: foxauth.RoleUser, CreatedBy: "admin", CreatedAt: day0, ExpiresAt: expires}
}

func registrant(id, username string, at time.Time) foxauth.NewUser {
	n := newUser(id, username, "")
	n.CreatedAt = at
	return n
}

func TestInviteRoundTrip(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	in := newInvite("i1", day0.Add(time.Hour))
	in.Note, in.Role, in.Data = "for Ann", foxauth.RoleAdmin, json.RawMessage(`{"a":1}`)
	if err := s.CreateInvite(ctx, in, hashA); err != nil {
		t.Fatal(err)
	}
	got, err := s.InviteByHash(ctx, hashA)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "i1" || got.Note != "for Ann" || got.Role != foxauth.RoleAdmin || string(got.Data) != `{"a":1}` ||
		got.CreatedBy != "admin" || !got.UsedAt.IsZero() || !got.ExpiresAt.Equal(in.ExpiresAt) {
		t.Errorf("got %+v", got)
	}
	if _, err := s.InviteByHash(ctx, []byte("other")); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("unknown hash: %v", err)
	}
}

func TestRegisterSpendsInviteOnce(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if err := s.CreateInvite(ctx, newInvite("i1", day0.Add(time.Hour)), hashA); err != nil {
		t.Fatal(err)
	}
	u, err := s.Register(ctx, registrant("u1", "one", day0), hashA, foxauth.SignInWays{})
	if err != nil {
		t.Fatal(err)
	}
	if u.ID != "u1" {
		t.Errorf("user = %+v", u)
	}
	inv, _ := s.InviteByHash(ctx, hashA)
	if inv.UsedBy != "u1" || !inv.UsedAt.Equal(day0) {
		t.Errorf("invite = %+v", inv)
	}
	if _, err := s.Register(ctx, registrant("u2", "two", day0), hashA, foxauth.SignInWays{}); !errors.Is(err, foxauth.ErrUsed) {
		t.Errorf("second use: %v", err)
	}
	if _, err := s.UserByID(ctx, "u2"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("second user exists: %v", err)
	}
}

func TestRegisterTakesRoleFromInvite(t *testing.T) {
	s := newStore(t)
	addAdmin(t, s, "admin", "boss") // who made the invite
	in := newInvite("i1", day0.Add(time.Hour))
	in.Role = foxauth.RoleAdmin
	if err := s.CreateInvite(t.Context(), in, hashA); err != nil {
		t.Fatal(err)
	}
	n := registrant("u1", "one", day0) // asks for the role user
	if u, err := s.Register(t.Context(), n, hashA, foxauth.SignInWays{}); err != nil || u.Role != foxauth.RoleAdmin {
		t.Errorf("user = %+v, %v", u, err)
	}
}

func TestRegisterRefusesExpired(t *testing.T) {
	s := newStore(t)
	if err := s.CreateInvite(t.Context(), newInvite("i1", day0.Add(time.Hour)), hashA); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register(t.Context(), registrant("u1", "one", day0.Add(time.Hour)), hashA, foxauth.SignInWays{}); !errors.Is(err, foxauth.ErrUsed) {
		t.Errorf("at the expiry second: %v", err)
	}
}

func TestRegisterTakenKeepsInvite(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if _, err := s.CreateUser(ctx, newUser("u0", "fox", "fox@example.com")); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateInvite(ctx, newInvite("i1", day0.Add(time.Hour)), hashA); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register(ctx, registrant("u1", "fox", day0), hashA, foxauth.SignInWays{}); !errors.Is(err, foxauth.ErrUsernameTaken) || !errors.Is(err, foxauth.ErrTaken) {
		t.Errorf("username: %v", err)
	}
	n := registrant("u1", "new", day0)
	n.Email = "fox@example.com"
	if _, err := s.Register(ctx, n, hashA, foxauth.SignInWays{}); !errors.Is(err, foxauth.ErrEmailTaken) || errors.Is(err, foxauth.ErrUsernameTaken) {
		t.Errorf("email: %v", err)
	}
	if inv, _ := s.InviteByHash(ctx, hashA); !inv.UsedAt.IsZero() {
		t.Errorf("a failed registration spent the invite")
	}
}

func TestRegisterWithoutInvite(t *testing.T) {
	s := newStore(t)
	if u, err := s.Register(t.Context(), registrant("u1", "one", day0), nil, foxauth.SignInWays{}); err != nil || u.Username != "one" {
		t.Errorf("user = %+v, %v", u, err)
	}
}

// A setup link works while there is no admin who can sign in, whatever way in the settings offer.
func TestRegisterSetupInviteNeedsNoAbleAdmin(t *testing.T) {
	const issuer = "https://idp.example.com"
	byUsername := foxauth.SignInWays{Identifier: foxauth.ByUsername}
	byEmail := foxauth.SignInWays{Identifier: foxauth.ByEmail}
	for name, c := range map[string]struct {
		username, email, hash, issuer string
		ways                          foxauth.SignInWays
		able                          bool
	}{
		"username and password":       {"boss", "", "hash", "", byUsername, true},
		"the default identifier":      {"boss", "", "hash", "", foxauth.SignInWays{}, true},
		"address and password":        {"", "boss@example.com", "hash", "", byEmail, true},
		"username without a password": {"boss", "", "", "", byUsername, false},
		"username, but by email":      {"boss", "", "hash", "", byEmail, false},
		"address, but by username":    {"", "boss@example.com", "hash", "", byUsername, false},
		"the provider":                {"boss", "", "", issuer, foxauth.SignInWays{Issuer: issuer}, true},
		"another provider":            {"boss", "", "", issuer, foxauth.SignInWays{Issuer: issuer + "/"}, false},
		"no provider now":             {"boss", "", "", issuer, byUsername, false},
	} {
		t.Run(name, func(t *testing.T) {
			db := openDB(t)
			s, err := sqlite.New(t.Context(), db, sqlite.Options{})
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			in := newInvite("i1", day0.Add(time.Hour))
			in.Role, in.Setup, in.CreatedBy = foxauth.RoleAdmin, true, ""
			if err := s.CreateInvite(ctx, in, hashA); err != nil {
				t.Fatal(err)
			}
			admin := newUser("a1", c.username, c.email)
			admin.Role, admin.PasswordHash, admin.Issuer = foxauth.RoleAdmin, c.hash, c.issuer
			if c.issuer != "" {
				admin.Subject = "sub-1"
			}
			user := newUser("u0", "fox", "fox@example.com") // no admin, so no obstacle
			user.PasswordHash = "hash"
			for _, u := range []foxauth.NewUser{admin, user} {
				if _, err := s.CreateUser(ctx, u); err != nil {
					t.Fatal(err)
				}
			}

			able, spent := 0, 1
			var want error
			if c.able {
				able, spent, want = 1, 0, foxauth.ErrUsed
			}
			if n, err := s.CountAbleAdmins(ctx, c.ways); err != nil || n != able {
				t.Errorf("CountAbleAdmins = %d, %v, want %d", n, err, able)
			}
			if _, err := s.Register(ctx, registrant("u1", "late", day0), hashA, c.ways); !errors.Is(err, want) {
				t.Errorf("Register = %v, want %v", err, want)
			}
			if n := queryInt(t, db, `SELECT COUNT(*) FROM auth_invites WHERE used_at <> 0`); n != spent {
				t.Errorf("%d setup links spent, want %d", n, spent)
			}
		})
	}
}

func TestSetupInviteReplacesPrevious(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	for i, hash := range [][]byte{hashA, []byte("hash-b")} {
		in := newInvite(fmt.Sprintf("i%d", i), day0.Add(time.Hour))
		in.Role, in.Setup = foxauth.RoleAdmin, true
		if err := s.CreateInvite(ctx, in, hash); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.InviteByHash(ctx, hashA); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("the first setup link survived: %v", err)
	}
	if _, err := s.InviteByHash(ctx, []byte("hash-b")); err != nil {
		t.Errorf("the second: %v", err)
	}
}

func TestInvitesAndRevoke(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	setup := newInvite("setup", day0.Add(time.Hour))
	setup.Setup = true
	older, newer := newInvite("old", day0.Add(time.Hour)), newInvite("new", day0.Add(time.Hour))
	older.CreatedAt = day0.Add(-time.Minute)
	for i, in := range []foxauth.Invite{setup, older, newer} {
		if err := s.CreateInvite(ctx, in, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.Invites(ctx)
	if err != nil || len(list) != 2 || list[0].ID != "new" || list[1].ID != "old" {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if err := s.RevokeInvite(ctx, "old"); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeInvite(ctx, "old"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("twice: %v", err)
	}
	if err := s.RevokeInvite(ctx, "setup"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("setup link by id: %v", err)
	}
	if _, err := s.Register(ctx, registrant("u1", "one", day0), []byte{2}, foxauth.SignInWays{}); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeInvite(ctx, "new"); !errors.Is(err, foxauth.ErrUsed) {
		t.Errorf("used: %v", err)
	}
}

func TestOnRegisterRollsBack(t *testing.T) {
	boom := errors.New("boom")
	s, err := sqlite.New(t.Context(), openDB(t), sqlite.Options{
		OnRegister: func(ctx context.Context, tx *sql.Tx, u foxauth.User, data json.RawMessage) error { return boom },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateInvite(t.Context(), newInvite("i1", day0.Add(time.Hour)), hashA); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register(t.Context(), registrant("u1", "one", day0), hashA, foxauth.SignInWays{}); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if inv, _ := s.InviteByHash(t.Context(), hashA); !inv.UsedAt.IsZero() {
		t.Error("the invite stayed spent")
	}
	if _, err := s.UserByID(t.Context(), "u1"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Error("the user stayed")
	}
}

// Many people race for one invite: exactly one wins and nobody sees "database is locked",
// whether or not the service's DSN asks for immediate transactions.
func TestRegisterRace(t *testing.T) {
	for name, extra := range map[string]string{"immediate": "&_txlock=immediate", "deferred": ""} {
		t.Run(name, func(t *testing.T) {
			s, err := sqlite.New(t.Context(), openDBWith(t, extra), sqlite.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.CreateInvite(t.Context(), newInvite("i1", day0.Add(time.Hour)), hashA); err != nil {
				t.Fatal(err)
			}
			const workers = 8
			errs := make([]error, workers)
			var wg sync.WaitGroup
			for i := range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, errs[i] = s.Register(t.Context(), registrant(fmt.Sprintf("u%d", i), fmt.Sprintf("user%d", i), day0), hashA, foxauth.SignInWays{})
				}()
			}
			wg.Wait()
			won := 0
			for _, err := range errs {
				switch {
				case err == nil:
					won++
				case !errors.Is(err, foxauth.ErrUsed):
					t.Errorf("a loser got %v, want ErrUsed", err)
				}
			}
			if won != 1 {
				t.Errorf("%d winners, want 1", won)
			}
		})
	}
}
