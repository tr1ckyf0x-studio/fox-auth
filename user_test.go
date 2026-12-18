package foxauth_test

import (
	"strings"
	"testing"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

func TestNormalizeUsername(t *testing.T) {
	got, err := foxauth.NormalizeUsername("Vlad ")
	if err != nil || got != "vlad" {
		t.Fatalf("got %q, %v; want vlad", got, err)
	}
	for _, ok := range []string{"ab", "a.b_c-d", "0day", strings.Repeat("a", 32)} {
		if _, err := foxauth.NormalizeUsername(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a", "a b", "me@example.com", ".ab", "-ab", "\u212Aate", "İvan", "вася", strings.Repeat("a", 33)} {
		if _, err := foxauth.NormalizeUsername(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestNormalizeEmail(t *testing.T) {
	got, err := foxauth.NormalizeEmail(" Me@Example.COM ")
	if err != nil || got != "me@example.com" {
		t.Fatalf("got %q, %v; want me@example.com", got, err)
	}
	for _, bad := range []string{"Me <me@example.com>", "me", "", "\u212Aate@example.com", "вася@example.com"} {
		if _, err := foxauth.NormalizeEmail(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
