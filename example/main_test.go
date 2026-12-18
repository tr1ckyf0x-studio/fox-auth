package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"testing"
)

// TestExampleFlow is a new installation from its first start: the setup link from the log makes the
// admin, the admin's invite makes the second person, and what the invite grants is in the service's
// own table.
func TestExampleFlow(t *testing.T) {
	database := filepath.Join(t.TempDir(), "example.db")
	app := start(t, database)

	admin := app.browser()
	status, body := admin.do("POST", "/api/auth/register", map[string]any{
		"token": secretOf(t, app.setupLink), "username": "alice", "password": "correct horse battery",
	})
	if status != http.StatusCreated || !strings.Contains(body, `"role":"admin"`) {
		t.Fatalf("setup answered %d %s", status, body)
	}

	status, body = admin.do("POST", "/api/auth/admin/invites", map[string]any{
		"note": "Bob", "data": map[string]any{"apps": []string{"demo"}},
	})
	var made struct{ Link string }
	if err := json.Unmarshal([]byte(body), &made); status != http.StatusCreated || err != nil {
		t.Fatalf("invite answered %d %s", status, body)
	}

	guest := app.browser()
	if status, _ := guest.do("GET", "/api/apps", nil); status != http.StatusUnauthorized {
		t.Errorf("a visitor got %d from /api/apps, want 401", status)
	}
	status, body = guest.do("POST", "/api/auth/register", map[string]any{
		"token": secretOf(t, made.Link), "username": "bob", "password": "another long password",
	})
	if status != http.StatusCreated || !strings.Contains(body, `"role":"user"`) {
		t.Fatalf("registration answered %d %s", status, body)
	}
	var bob struct{ ID string }
	if err := json.Unmarshal([]byte(body), &bob); err != nil {
		t.Fatal(err)
	}

	if status, body := guest.do("GET", "/api/apps", nil); status != http.StatusOK || body != `["demo"]` {
		t.Errorf("/api/apps answered %d %s", status, body)
	}
	if status, body := guest.do("GET", "/api/access", nil); status != http.StatusForbidden {
		t.Errorf("/api/access answered %d %s to a user, want 403", status, body)
	}
	if status, body := admin.do("GET", "/api/access", nil); status != http.StatusOK || !strings.Contains(body, `"app":"demo"`) {
		t.Errorf("/api/access answered %d %s to the admin", status, body)
	}
	app.stop()

	db, err := sql.Open("sqlite", "file:"+database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var granted string
	err = db.QueryRow(`SELECT app FROM app_access JOIN auth_users ON id = user_id WHERE username = 'bob'`).Scan(&granted)
	if err != nil || granted != "demo" {
		t.Errorf("the service's own table has %q, %v", granted, err)
	}

	// The second start finds both sets of migrations done and an admin in place.
	again := start(t, database)
	if again.setupLink != "" {
		t.Error("a setup link although there is an admin")
	}
	if status, body := again.browser().do("POST", "/api/auth/login", map[string]any{
		"login": "bob", "password": "another long password",
	}); status != http.StatusOK {
		t.Errorf("sign-in after a restart answered %d %s", status, body)
	}

	// Deleting a person takes their rows in the service's table along.
	admin = again.browser()
	if status, body := admin.do("POST", "/api/auth/login", map[string]any{
		"login": "alice", "password": "correct horse battery",
	}); status != http.StatusOK {
		t.Fatalf("the admin's sign-in answered %d %s", status, body)
	}
	if status, body := admin.do("DELETE", "/api/auth/admin/users/"+bob.ID, nil); status != http.StatusNoContent {
		t.Errorf("deleting answered %d %s", status, body)
	}
	if _, body := admin.do("GET", "/api/access", nil); body != "[]" {
		t.Errorf("/api/access has %s after the person was deleted", body)
	}
	again.stop()
}

func TestRunRefusesBadSettings(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"public address": {"PUBLIC_URL": "http://example.com"},
		"mail server":    {"SMTP_ADDR": "mail.example.com"},
		"listen address": {"LISTEN": "nowhere"},
	} {
		env["DATABASE"] = filepath.Join(t.TempDir(), "example.db")
		if err := run(t.Context(), getenv(env), slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%s: run accepted %v", name, env)
		}
	}
}

func getenv(env map[string]string) func(string) string {
	return func(name string) string { return env[name] }
}

// app is the running example.
type app struct {
	t         *testing.T
	url       string
	setupLink string // "" if it logged none
	stop      func() // returns when run has
}

// start runs the example on a free port and returns when it listens. What it needs to know it reads
// from the log, as a person would; run logs the address last, when connections are already accepted.
func start(t *testing.T, database string) *app {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	logRead, logWrite := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := run(ctx, getenv(map[string]string{"DATABASE": database, "LISTEN": "127.0.0.1:0"}),
			slog.New(slog.NewJSONHandler(logWrite, nil)))
		logWrite.CloseWithError(io.EOF)
		done <- err
	}()

	a := &app{t: t}
	stopped := false
	a.stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		if err := <-done; err != nil {
			t.Errorf("run: %v", err)
		}
	}
	t.Cleanup(a.stop)

	lines := json.NewDecoder(logRead)
	for a.url == "" {
		var line struct{ Msg, Link, Address string }
		if err := lines.Decode(&line); err != nil {
			t.Fatalf("the log ended before the example was listening: %v", err)
		}
		if line.Link != "" {
			a.setupLink = line.Link
		}
		if line.Address != "" {
			a.url = "http://" + line.Address
		}
	}
	go io.Copy(io.Discard, logRead) // or the next line would block the example
	return a
}

// browser is one person's: it keeps its own cookies.
type browser struct {
	app    *app
	client *http.Client
}

func (a *app) browser() browser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		a.t.Fatal(err)
	}
	return browser{a, &http.Client{Jar: jar}}
}

func (b browser) do(method, path string, body any) (status int, answer string) {
	t := b.app.t
	t.Helper()
	var sent io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		sent = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, b.app.url+path, sent)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, strings.TrimSpace(string(data))
}

func secretOf(t *testing.T, link string) string {
	t.Helper()
	_, secret, found := strings.Cut(link, "#token=")
	if !found {
		t.Fatalf("no secret in the link %q", link)
	}
	return secret
}
