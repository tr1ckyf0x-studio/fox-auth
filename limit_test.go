package foxauth_test

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

func TestLimiterWindow(t *testing.T) {
	clock := &fakeClock{now: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
	l := foxauth.NewLimiter(clock.Now, 3, 15*time.Minute)

	for i := range 3 {
		if ok, _ := l.Take("k"); !ok {
			t.Fatalf("attempt %d refused", i+1)
		}
		clock.Advance(time.Minute) // later attempts must not push the end of the window back
	}
	ok, retry := l.Take("k")
	if ok || retry != 12*time.Minute {
		t.Fatalf("fourth attempt: ok=%v retry=%v, want refused for 12m", ok, retry)
	}
	if ok, _ := l.Take("other"); !ok {
		t.Fatal("another key was refused")
	}

	clock.Advance(12 * time.Minute)
	if ok, _ := l.Take("k"); !ok {
		t.Fatal("still refused when the window is over")
	}
}

func TestLimiterGiveBackAndReset(t *testing.T) {
	clock := &fakeClock{now: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
	l := foxauth.NewLimiter(clock.Now, 2, time.Hour)

	l.Take("k")
	l.Take("k")
	l.GiveBack("k")
	if ok, _ := l.Take("k"); !ok {
		t.Fatal("a returned attempt was not free again")
	}
	if ok, _ := l.Take("k"); ok {
		t.Fatal("third attempt passed")
	}
	l.Reset("k")
	if ok, _ := l.Take("k"); !ok {
		t.Fatal("reset did not clear the key")
	}
	l.GiveBack("never-seen") // must not panic or invent a key
	l.Reset("never-seen")
}

func TestLimiterIsBounded(t *testing.T) {
	clock := &fakeClock{now: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
	l := foxauth.NewLimiter(clock.Now, 1, time.Hour)

	l.Take("first")
	if ok, _ := l.Take("first"); ok {
		t.Fatal("second attempt passed")
	}
	// Live keys only: the oldest is dropped to make room, memory stays capped.
	for i := range 10_000 {
		clock.Advance(time.Millisecond)
		l.Take(fmt.Sprint("key", i))
	}
	if ok, _ := l.Take("first"); !ok {
		t.Fatal("the oldest key survived a full limiter")
	}
	if n := l.Len(); n > 10_000 {
		t.Fatalf("limiter holds %d keys", n)
	}
}

func TestLimiterDropsExpiredWhenFull(t *testing.T) {
	clock := &fakeClock{now: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
	l := foxauth.NewLimiter(clock.Now, 1, time.Minute)
	for i := range 10_000 {
		l.Take(fmt.Sprint("old", i))
	}
	clock.Advance(time.Minute)
	l.Take("fresh")
	if n := l.Len(); n != 1 {
		t.Fatalf("limiter holds %d keys after the window, want 1", n)
	}
}

func TestAddressKey(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		same bool
	}{
		{"192.0.2.1", "192.0.2.2", false},
		{"192.0.2.1", "192.0.2.1", true},
		{"2001:db8::1", "2001:db8::ffff", true},       // one /64
		{"2001:db8:0:0::1", "2001:db8:0:1::1", false}, // another /64
		{"192.0.2.1", "::ffff:192.0.2.1", true},       // mapped addresses are the same host
	} {
		got := foxauth.AddressKey(netip.MustParseAddr(tc.a)) == foxauth.AddressKey(netip.MustParseAddr(tc.b))
		if got != tc.same {
			t.Errorf("%s vs %s: same=%v, want %v", tc.a, tc.b, got, tc.same)
		}
	}
	if foxauth.AddressKey(netip.Addr{}) == "" {
		t.Error("an unreadable address gets no key")
	}
}
