package sqlite_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

const issuer = "https://idp.example.com"

// external is a user who signs in at the provider as subject.
func external(id, username, subject string) foxauth.NewUser {
	n := newUser(id, username, "")
	n.Issuer, n.Subject = issuer, subject
	return n
}

func register(t *testing.T, s *sqlite.Store, n foxauth.NewUser) {
	t.Helper()
	if _, err := s.Register(t.Context(), n, nil, foxauth.SignInWays{}); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityRoundTrip(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	register(t, s, external("u1", "fox", "sub-1"))
	if _, err := s.CreateUser(ctx, newUser("u2", "cat", "")); err != nil { // without an identity
		t.Fatal(err)
	}
	if u, err := s.UserByIdentity(ctx, issuer, "sub-1"); err != nil || u.ID != "u1" || u.Username != "fox" || u.HasPassword {
		t.Errorf("user = %+v, %v", u, err)
	}
	for _, other := range [][2]string{
		{issuer, "SUB-1"}, {issuer, "sub-2"}, {issuer + "/", "sub-1"}, {"", ""},
	} {
		if _, err := s.UserByIdentity(ctx, other[0], other[1]); !errors.Is(err, foxauth.ErrNotFound) {
			t.Errorf("identity %q: %v", other, err)
		}
	}
}

// The identity is the first thing to ask about: a second sign-in of the same person collides in
// the username and the address as well, and those would send the caller looking for another name.
func TestIdentityIsUnique(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	first := external("u1", "fox", "sub-1")
	first.Email = "fox@example.com"
	register(t, s, first)
	again := first
	again.ID = "u2"
	if _, err := s.Register(ctx, again, nil, foxauth.SignInWays{}); !errors.Is(err, foxauth.ErrIdentityTaken) || !errors.Is(err, foxauth.ErrTaken) {
		t.Errorf("same identity, name and address: %v", err)
	}
	if _, err := s.Register(ctx, external("u3", "wolf", "sub-1"), nil, foxauth.SignInWays{}); !errors.Is(err, foxauth.ErrIdentityTaken) {
		t.Errorf("same identity, another name: %v", err)
	}
	if _, err := s.UserByUsername(ctx, "wolf"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("the refused account was created: %v", err)
	}
	if _, err := s.Register(ctx, external("u4", "fox", "sub-2"), nil, foxauth.SignInWays{}); !errors.Is(err, foxauth.ErrUsernameTaken) {
		t.Errorf("another identity, same name: %v", err)
	}
}

func TestSameIdentityInParallelWithoutImmediateTx(t *testing.T) {
	s, err := sqlite.New(t.Context(), openDBWith(t, ""), sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	const workers = 8
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			_, errs[i] = s.Register(t.Context(), external(fmt.Sprintf("u%d", i), fmt.Sprintf("fox-%d", i), "sub-1"), nil, foxauth.SignInWays{})
		})
	}
	wg.Wait()
	created := 0
	for _, err := range errs {
		switch {
		case err == nil:
			created++
		case !errors.Is(err, foxauth.ErrIdentityTaken):
			t.Errorf("unexpected error: %v", err)
		}
	}
	if users, _ := s.Users(t.Context()); created != 1 || len(users) != 1 {
		t.Errorf("%d registrations succeeded, %d users", created, len(users))
	}
}

func TestRegisterKeepsAFixedRole(t *testing.T) {
	s := newStore(t)
	addAdmin(t, s, "admin", "boss") // who made the invite
	ctx := t.Context()
	inv := newInvite("i1", t0.AddDate(0, 0, 7))
	inv.Role = foxauth.RoleAdmin
	if err := s.CreateInvite(ctx, inv, []byte("h1")); err != nil {
		t.Fatal(err)
	}
	n := external("u1", "fox", "sub-1")
	n.CreatedAt, n.FixedRole = t0, true
	if u, err := s.Register(ctx, n, []byte("h1"), foxauth.SignInWays{}); err != nil || u.Role != foxauth.RoleUser {
		t.Errorf("role %q, %v", u.Role, err)
	}
	if u, err := s.UserByID(ctx, "u1"); err != nil || u.Role != foxauth.RoleUser {
		t.Errorf("stored role %q, %v", u.Role, err)
	}
	if inv, err := s.InviteByHash(ctx, []byte("h1")); err != nil || inv.UsedBy != "u1" {
		t.Errorf("invite used by %q, %v", inv.UsedBy, err)
	}
}

func TestCreateIdentitySession(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	register(t, s, external("u1", "fox", "sub-1"))
	register(t, s, external("u2", "cat", "sub-2"))

	if err := s.CreateIdentitySession(ctx, "u1", sessionAt("s1", t0), []byte("t1"), issuer, "sub-1"); err != nil {
		t.Fatal(err)
	}
	if sess, user, err := s.SessionUser(ctx, []byte("t1")); err != nil || sess != sessionAt("s1", t0) || user.ID != "u1" {
		t.Fatalf("session = %+v of %q, %v", sess, user.ID, err)
	}
	if err := s.CreateIdentitySession(ctx, "u1", sessionAt("s2", t0), []byte("t2"), issuer, "sub-2"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("another user's identity: %v", err)
	}
	if err := s.DeleteUser(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateIdentitySession(ctx, "u1", sessionAt("s3", t0), []byte("t3"), issuer, "sub-1"); !errors.Is(err, foxauth.ErrNotFound) {
		t.Errorf("deleted identity: %v", err)
	}
}

func TestDeleteUserRemovesIdentitiesWithoutForeignKeys(t *testing.T) {
	db := openDBWithoutForeignKeys(t)
	s, err := sqlite.New(t.Context(), db, sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	register(t, s, external("u1", "fox", "sub-1"))
	if err := s.DeleteUser(t.Context(), "u1"); err != nil {
		t.Fatal(err)
	}
	if n := queryInt(t, db, "SELECT COUNT(*) FROM auth_identities"); n != 0 {
		t.Errorf("%d identities left", n)
	}
	register(t, s, external("u2", "fox", "sub-1")) // the person may come back
}

func TestHalfAnIdentityIsRefused(t *testing.T) {
	s := newStore(t)
	for _, half := range [][2]string{{issuer, ""}, {"", "sub-1"}} {
		n := newUser("u1", "fox", "")
		n.Issuer, n.Subject = half[0], half[1]
		if _, err := s.CreateUser(t.Context(), n); err == nil {
			t.Errorf("CreateUser accepted %q", half)
		}
		if _, err := s.Register(t.Context(), n, nil, foxauth.SignInWays{}); err == nil {
			t.Errorf("Register accepted %q", half)
		}
	}
	if users, err := s.Users(t.Context()); err != nil || len(users) != 0 {
		t.Errorf("%d users, %v", len(users), err)
	}
}

func TestShutOut(t *testing.T) {
	for _, demote := range []bool{true, false} {
		s := newStore(t)
		ctx := t.Context()
		addAdmin(t, s, "u1", "fox") // the last admin, which is no protection here
		addAdmin(t, s, "u2", "cat")
		if err := s.SyncRole(ctx, "u2", foxauth.RoleUser); err != nil {
			t.Fatal(err)
		}
		for i, user := range []string{"u1", "u1", "u2"} {
			id := fmt.Sprint("s", i)
			if err := s.CreateSession(ctx, user, sessionAt(id, t0), []byte(id)); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.ShutOut(ctx, "u1", demote); err != nil {
			t.Fatal(err)
		}
		want := foxauth.RoleAdmin
		if demote {
			want = foxauth.RoleUser
		}
		if u, err := s.UserByID(ctx, "u1"); err != nil || u.Role != want {
			t.Errorf("demote %v: role %q, %v", demote, u.Role, err)
		}
		mine, _ := s.Sessions(ctx, "u1")
		others, _ := s.Sessions(ctx, "u2")
		if len(mine) != 0 || len(others) != 1 {
			t.Errorf("demote %v: %d sessions left, %d of another user", demote, len(mine), len(others))
		}
		if err := s.ShutOut(ctx, "nobody", demote); err != nil {
			t.Errorf("demote %v: an account that is gone: %v", demote, err)
		}
	}
}
