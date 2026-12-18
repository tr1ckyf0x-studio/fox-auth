package foxauth_test

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

func TestPolicy(t *testing.T) {
	// Characters count, not bytes: nine Cyrillic letters are 18 bytes.
	if err := foxauth.CheckPolicy(strings.Repeat("я", 9)); !errors.Is(err, foxauth.ErrPasswordTooShort) {
		t.Errorf("9 characters: %v", err)
	}
	if err := foxauth.CheckPolicy(strings.Repeat("a", 10)); err != nil {
		t.Errorf("10 characters: %v", err)
	}
	if err := foxauth.CheckPolicy(strings.Repeat("a", 256)); err != nil {
		t.Errorf("256 bytes: %v", err)
	}
	if err := foxauth.CheckPolicy(strings.Repeat("a", 257)); !errors.Is(err, foxauth.ErrPasswordTooLong) {
		t.Errorf("257 bytes: %v", err)
	}
}

func TestHashFormat(t *testing.T) {
	a, err := foxauth.HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := foxauth.HashPassword("correct horse battery")
	if !strings.HasPrefix(a, "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Errorf("unexpected format: %.40s", a)
	}
	if a == b {
		t.Error("two hashes of one password are equal")
	}
	ok, outdated, err := foxauth.VerifyPassword(a, "correct horse battery")
	if err != nil || !ok || outdated {
		t.Errorf("verify own hash: ok=%v outdated=%v err=%v", ok, outdated, err)
	}
	if ok, _, _ := foxauth.VerifyPassword(a, "wrong horse battery"); ok {
		t.Error("wrong password verified")
	}
}

// The other tests hash cheaply; what New gives a service must stay at full strength.
func TestNewHashesAtFullStrength(t *testing.T) {
	a, err := foxauth.New(t.Context(), foxauth.Config{PublicURL: "https://example.com"}, stubStore{})
	if err != nil {
		t.Fatal(err)
	}
	const full = "$argon2id$v=19$m=65536,t=3,p=4$"
	h, err := a.Hash(goodPassword)
	if err != nil || !strings.HasPrefix(h, full) {
		t.Errorf("hash = %.40s, %v", h, err)
	}
	if ok, outdated, err := a.Verify(h, goodPassword); !ok || outdated || err != nil {
		t.Errorf("verify: ok=%v outdated=%v err=%v", ok, outdated, err)
	}
	if h := a.DummyHash(); !strings.HasPrefix(h, full) {
		t.Errorf("dummy hash = %.40s", h)
	}
}

// phc builds a hash the way another service would.
func phc(t *testing.T, password string, m, tm uint32, p uint8) string {
	t.Helper()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	key := argon2.IDKey([]byte(password), salt, tm, m, p, 32)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", m, tm, p, enc.EncodeToString(salt), enc.EncodeToString(key))
}

func TestVerifyOtherParameters(t *testing.T) {
	h := phc(t, "some password here", 19456, 2, 1)
	ok, outdated, err := foxauth.VerifyPassword(h, "some password here")
	if err != nil || !ok || !outdated {
		t.Errorf("ok=%v outdated=%v err=%v", ok, outdated, err)
	}
}

func TestVerifyRefusesHostileHashes(t *testing.T) {
	salt := base64.RawStdEncoding.EncodeToString(make([]byte, 16))
	key := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	tests := map[string]string{
		"empty":          "",
		"not argon":      "$2a$10$abcdefghijklmnopqrstuv",
		"argon2i":        "$argon2i$v=19$m=65536,t=3,p=4$" + salt + "$" + key,
		"old version":    "$argon2id$v=16$m=65536,t=3,p=4$" + salt + "$" + key,
		"huge memory":    "$argon2id$v=19$m=1048576,t=3,p=4$" + salt + "$" + key,
		"many passes":    "$argon2id$v=19$m=65536,t=11,p=4$" + salt + "$" + key,
		"zero passes":    "$argon2id$v=19$m=65536,t=0,p=4$" + salt + "$" + key,
		"zero threads":   "$argon2id$v=19$m=65536,t=3,p=0$" + salt + "$" + key,
		"too many thr":   "$argon2id$v=19$m=65536,t=3,p=256$" + salt + "$" + key,
		"zero memory":    "$argon2id$v=19$m=0,t=3,p=4$" + salt + "$" + key,
		"bad salt":       "$argon2id$v=19$m=65536,t=3,p=4$!!$" + key,
		"empty key":      "$argon2id$v=19$m=65536,t=3,p=4$" + salt + "$",
		"missing field":  "$argon2id$v=19$m=65536,t=3,p=4$" + salt,
		"garbage params": "$argon2id$v=19$m=x,t=y,p=z$" + salt + "$" + key,
	}
	for name, h := range tests {
		t.Run(name, func(t *testing.T) {
			ok, _, err := foxauth.VerifyPassword(h, "whatever password")
			if ok || err == nil {
				t.Errorf("ok=%v err=%v", ok, err)
			}
		})
	}
}

func TestPasswordUnicode(t *testing.T) {
	composed := "пароль-\u0439-123"
	decomposed := "пароль-\u0438\u0306-123"
	h, err := foxauth.HashPassword(composed)
	if err != nil {
		t.Fatal(err)
	}
	for name, pw := range map[string]string{"composed": composed, "decomposed": decomposed} {
		if ok, _, err := foxauth.VerifyPassword(h, pw); err != nil || !ok {
			t.Errorf("%s: ok=%v err=%v", name, ok, err)
		}
	}
}
