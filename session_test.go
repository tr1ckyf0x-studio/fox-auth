package foxauth_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

const day = 24 * time.Hour

func TestCookie(t *testing.T) {
	for _, tc := range []struct {
		publicURL, name string
		secure          bool
	}{
		{"https://example.com", "__Host-foxauth", true},
		{"HTTPS://Example.COM", "__Host-foxauth", true},
		{"http://localhost", "foxauth", false},
	} {
		t.Run(tc.publicURL, func(t *testing.T) {
			env := newTestAuth(t, func(c *foxauth.Config) { c.PublicURL = tc.publicURL })
			id := env.AddUser("fox", foxauth.RoleUser)
			rec := httptest.NewRecorder()
			if err := foxauth.StartSession(env.Auth, rec, httptest.NewRequest("GET", "/", nil), id); err != nil {
				t.Fatal(err)
			}
			cookies := rec.Result().Cookies()
			if len(cookies) != 1 {
				t.Fatalf("got %d cookies", len(cookies))
			}
			c := cookies[0]
			if c.Name != tc.name || c.Value == "" || !c.HttpOnly || c.Secure != tc.secure ||
				c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" || c.MaxAge != int(400*day/time.Second) {
				t.Fatalf("unexpected cookie: %+v", c)
			}
		})
	}
}

func TestShortSessionsStillSlide(t *testing.T) {
	t.Run("12 hours, used every hour, alive at hour 30", func(t *testing.T) {
		env := newTestAuth(t, func(c *foxauth.Config) { c.SessionTTL = 12 * time.Hour })
		env.Login(env.AddUser("fox", foxauth.RoleUser))
		for h := 1; h <= 30; h++ {
			env.Clock.Advance(time.Hour)
			if status, _ := env.Get("/private"); status != http.StatusOK {
				t.Fatalf("hour %d: %d", h, status)
			}
		}
	})
	t.Run("36 hours, used at hour 23 and at hour 37", func(t *testing.T) {
		env := newTestAuth(t, func(c *foxauth.Config) { c.SessionTTL = 36 * time.Hour })
		env.Login(env.AddUser("fox", foxauth.RoleUser))
		for _, h := range []int{23, 14} { // hours 23 and 37
			env.Clock.Advance(time.Duration(h) * time.Hour)
			if status, _ := env.Get("/private"); status != http.StatusOK {
				t.Fatalf("after %v more hours: %d", h, status)
			}
		}
	})
}

func TestMiddlewarePutsTheSessionIntoTheContext(t *testing.T) {
	env := newTestAuth(t, nil)
	var got foxauth.Session
	var ok bool
	env.Mux.HandleFunc("GET /session", func(w http.ResponseWriter, r *http.Request) {
		got, ok = foxauth.SessionFrom(r.Context())
	})
	id := env.AddUser("fox", foxauth.RoleUser)
	env.Login(id)
	env.Get("/session")
	if !ok || !got.Current || got.ID == "" {
		t.Fatalf("session = %+v, %v", got, ok)
	}
	list, _ := env.Store.Sessions(t.Context(), id)
	if len(list) != 1 || list[0].ID != got.ID {
		t.Fatalf("context session %q is not the stored one: %+v", got.ID, list)
	}
}

func TestStartSessionNeverReusesToken(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddUser("fox", foxauth.RoleUser)
	var values []string
	for range 2 {
		rec := httptest.NewRecorder()
		// The second request carries the first cookie, as a fixation attack would.
		req := httptest.NewRequest("GET", "/", nil)
		if len(values) > 0 {
			req.AddCookie(&http.Cookie{Name: "foxauth", Value: values[0]})
		}
		if err := foxauth.StartSession(env.Auth, rec, req, id); err != nil {
			t.Fatal(err)
		}
		values = append(values, rec.Result().Cookies()[0].Value)
	}
	if values[0] == values[1] {
		t.Fatal("the token was reused")
	}
}

func TestSessionSlides(t *testing.T) {
	// Used on day 80, a session lives until day 170.
	for _, tc := range []struct {
		name   string
		finalD int
		want   int
	}{
		{"day 169 works", 169, http.StatusOK},
		{"day 171 does not", 171, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestAuth(t, nil)
			env.Login(env.AddUser("fox", foxauth.RoleUser))
			env.Clock.Advance(80 * day)
			if status, _ := env.Get("/private"); status != http.StatusOK {
				t.Fatalf("day 80: %d", status)
			}
			env.Clock.Advance(time.Duration(tc.finalD-80) * day)
			if status, _ := env.Get("/private"); status != tc.want {
				t.Fatalf("day %d: %d, want %d", tc.finalD, status, tc.want)
			}
		})
	}
}

func TestTouchAtMostDaily(t *testing.T) {
	env := newTestAuth(t, nil)
	env.Login(env.AddUser("fox", foxauth.RoleUser))
	for range 2 {
		env.Clock.Advance(time.Hour)
		env.Get("/private")
	}
	if n := env.Store.touches.Load(); n != 0 {
		t.Fatalf("%d writes within the first day, want 0", n)
	}
	env.Clock.Advance(day)
	env.Get("/private")
	env.Clock.Advance(time.Hour)
	env.Get("/private")
	if n := env.Store.touches.Load(); n != 1 {
		t.Fatalf("%d writes after a day of use, want 1", n)
	}
	// The write must reach the store, not only be attempted: read the session back.
	if got := env.QueryInt("SELECT last_seen FROM auth_sessions"); int64(got) != env.Clock.Now().Add(-time.Hour).Unix() {
		t.Fatalf("last_seen = %d, want the time of the touching request", got)
	}
}

func TestExpiredRowsAreRemoved(t *testing.T) {
	env := newTestAuth(t, func(c *foxauth.Config) { c.SessionTTL = 10 * time.Minute })
	id := env.AddUser("fox", foxauth.RoleUser)
	count := func() int { return env.QueryInt("SELECT COUNT(*) FROM auth_sessions") }

	env.Login(id) // sweeps (nothing to remove), then adds session 1
	env.Clock.Advance(20 * time.Minute)
	env.Login(id) // session 1 is expired, but the last sweep was only 20 minutes ago
	if count() != 2 || env.Store.expiredSweeps.Load() != 1 {
		t.Fatalf("rows = %d, sweeps = %d; want 2 and 1", count(), env.Store.expiredSweeps.Load())
	}
	env.Clock.Advance(time.Hour)
	env.Login(id) // an hour has passed: both old rows go
	if count() != 1 || env.Store.expiredSweeps.Load() != 2 {
		t.Fatalf("rows = %d, sweeps = %d; want 1 and 2", count(), env.Store.expiredSweeps.Load())
	}
}

func TestDeletedUserIsOutAtOnce(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddUser("fox", foxauth.RoleUser)
	env.Login(id)
	if status, _ := env.Get("/private"); status != http.StatusOK {
		t.Fatalf("before: %d", status)
	}
	if err := env.Store.DeleteUser(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if status, body := env.Get("/private"); status != http.StatusUnauthorized || !strings.Contains(body, `"unauthorized"`) {
		t.Fatalf("after: %d %s", status, body)
	}
}

func TestDemotedAdminIsForbiddenAtOnce(t *testing.T) {
	env := newTestAuth(t, nil)
	id := env.AddUser("boss", foxauth.RoleAdmin)
	env.AddUser("deputy", foxauth.RoleAdmin) // the last admin cannot be demoted
	env.Login(id)
	if status, _ := env.Get("/admin"); status != http.StatusOK {
		t.Fatalf("admin: %d", status)
	}
	if err := env.Store.SetRole(t.Context(), id, foxauth.RoleUser); err != nil {
		t.Fatal(err)
	}
	if status, body := env.Get("/admin"); status != http.StatusForbidden || !strings.Contains(body, `"forbidden"`) {
		t.Fatalf("demoted: %d %s", status, body)
	}
	if status, _ := env.Get("/private"); status != http.StatusOK {
		t.Fatalf("a plain user must still pass RequireUser: %d", status)
	}
}

func TestAdminGateAnswers401ToVisitors(t *testing.T) {
	env := newTestAuth(t, nil)
	if status, _ := env.Get("/admin"); status != http.StatusUnauthorized {
		t.Fatalf("got %d", status)
	}
}

func TestBrokenCookieIsAVisitor(t *testing.T) {
	env := newTestAuth(t, nil)
	for _, value := range []string{"garbage", "!!!", strings.Repeat("A", 5000)} {
		req, _ := http.NewRequestWithContext(t.Context(), "GET", env.Server.URL+"/whoami", nil)
		req.AddCookie(&http.Cookie{Name: "foxauth", Value: value})
		if status, body := env.Do(req); status != http.StatusOK || body != "" {
			t.Errorf("%.10q: %d %q", value, status, body)
		}
	}
}

func TestStoreFailureIsNotAVisitor(t *testing.T) {
	env := newTestAuth(t, nil)
	env.Login(env.AddUser("fox", foxauth.RoleUser))
	env.Store.failSessionUser.Store(true)
	if status, body := env.Get("/whoami"); status != http.StatusInternalServerError || !strings.Contains(body, `"internal"`) {
		t.Fatalf("got %d %s", status, body)
	}
}

func TestMiddlewareRefusesCrossSitePost(t *testing.T) {
	env := newTestAuth(t, nil)
	send := func(method, path, site string) (int, string) {
		req, _ := http.NewRequestWithContext(t.Context(), method, env.Server.URL+path, nil)
		req.Header.Set("Sec-Fetch-Site", site)
		return env.Do(req)
	}
	if status, body := send("POST", "/post", "cross-site"); status != http.StatusForbidden || !strings.Contains(body, `"cross_site"`) {
		t.Errorf("cross-site POST: %d %s", status, body)
	}
	if status, _ := send("GET", "/whoami", "cross-site"); status != http.StatusOK {
		t.Errorf("cross-site GET: %d", status)
	}
	if status, _ := send("POST", "/post", "same-origin"); status != http.StatusOK {
		t.Errorf("same-origin POST: %d", status)
	}
}
