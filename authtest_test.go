package foxauth_test

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

// testEnv is a whole service in miniature: Auth over a temporary SQLite file, a clock the
// test moves by hand, a mailer that remembers letters, and an HTTP client that keeps cookies.
// Later tasks add routes and helpers to it.
type testEnv struct {
	t      *testing.T
	Auth   *foxauth.Auth
	Store  *countingStore
	DB     *sql.DB
	Clock  *fakeClock
	Mailer *recordingMailer
	Mux    *http.ServeMux
	Server *httptest.Server
	Client *http.Client // has a cookie jar
}

// newTestAuth builds a testEnv. tweak, if not nil, may change the Config before New sees it.
// PublicURL is http://localhost, so the cookie is not Secure and the client can send it
// to the plain-HTTP test server.
func newTestAuth(t *testing.T, tweak func(*foxauth.Config)) *testEnv {
	t.Helper()
	return newTestAuthWith(t, tweak, sqlite.Options{}, "&_txlock=immediate")
}

// newTestAuthWith also takes the store's options and the end of the DSN, for tests of
// OnRegister and of a service that does not ask for immediate transactions.
func newTestAuthWith(t *testing.T, tweak func(*foxauth.Config), opts sqlite.Options, dsnExtra string) *testEnv {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "test.db") +
		"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)" + dsnExtra
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	inner, err := sqlite.New(t.Context(), db, opts)
	if err != nil {
		t.Fatal(err)
	}

	env := &testEnv{
		t:      t,
		Store:  &countingStore{Store: inner},
		DB:     db,
		Clock:  &fakeClock{now: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)},
		Mailer: &recordingMailer{},
		Mux:    http.NewServeMux(),
	}
	cfg := foxauth.Config{
		PublicURL: "http://localhost", Now: env.Clock.Now, Mailer: env.Mailer,
		Logger: slog.New(slog.DiscardHandler), // tests that look at the log bring their own
	}
	if tweak != nil {
		tweak(&cfg)
	}
	env.Auth, err = foxauth.New(t.Context(), cfg, env.Store)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(env.Auth.Wait)  // letters under way use the database, which closes after this
	env.Auth.UseCheapHashes() // at full strength the suite would spend its time in Argon2

	env.Server = httptest.NewServer(env.Auth.Middleware(env.Mux))
	t.Cleanup(env.Server.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	env.Client = &http.Client{Jar: jar}

	// Routes every session test needs. startSession is unexported, so "/test/login" reaches it
	// through export_test.go.
	env.Mux.HandleFunc("GET /test/login", func(w http.ResponseWriter, r *http.Request) {
		if err := foxauth.StartSession(env.Auth, w, r, r.URL.Query().Get("user")); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	env.Mux.HandleFunc("GET /whoami", func(w http.ResponseWriter, r *http.Request) {
		if u, ok := foxauth.UserFrom(r.Context()); ok {
			io.WriteString(w, u.Username)
		}
	})
	env.Mux.Handle("GET /private", env.Auth.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	env.Mux.Handle("GET /admin", env.Auth.RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	// The service wraps everything in Middleware, and Handler wraps itself again: that must be harmless.
	env.Mux.Handle("/api/auth/", env.Auth.Handler())
	env.Mux.HandleFunc("POST /post", func(w http.ResponseWriter, r *http.Request) {})
	return env
}

// AddUser stores a user with the given name and role and returns its id.
func (e *testEnv) AddUser(username string, role foxauth.Role) string {
	e.t.Helper()
	id := foxauth.NewID()
	_, err := e.Store.CreateUser(e.t.Context(), foxauth.NewUser{User: foxauth.User{
		ID: id, Username: username, Role: role, CreatedAt: e.Clock.Now(),
	}})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

// Login signs the client in as userID by way of startSession.
func (e *testEnv) Login(userID string) {
	e.t.Helper()
	if status, _ := e.Get("/test/login?user=" + userID); status != http.StatusOK {
		e.t.Fatalf("login answered %d", status)
	}
}

// Get returns the status and the body of a GET made with the cookie jar.
func (e *testEnv) Get(path string) (int, string) {
	e.t.Helper()
	req, err := http.NewRequestWithContext(e.t.Context(), http.MethodGet, e.Server.URL+path, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.Do(req)
}

// Do sends req with the cookie jar.
func (e *testEnv) Do(req *http.Request) (int, string) {
	e.t.Helper()
	resp, err := e.Client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// QueryInt runs a query that returns one integer.
func (e *testEnv) QueryInt(query string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.DB.QueryRow(query, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// Exec changes the database behind the store's back. It reports with Error and not Fatal, because
// the hooks of countingStore run in the server's goroutines.
func (e *testEnv) Exec(query string) {
	e.t.Helper()
	if _, err := e.DB.Exec(query); err != nil {
		e.t.Errorf("%s: %v", query, err)
	}
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// recordingMailer remembers the letters. onSend, if set before the first request, runs first;
// its error is the answer and then the letter is not recorded.
type recordingMailer struct {
	onSend func(ctx context.Context, msg foxauth.Message) error

	mu   sync.Mutex
	sent []foxauth.Message
}

func (m *recordingMailer) Send(ctx context.Context, msg foxauth.Message) error {
	if m.onSend != nil {
		if err := m.onSend(ctx, msg); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, msg)
	return nil
}

// Letters waits for the letters under way and returns those sent since the last call.
func (e *testEnv) Letters() []foxauth.Message {
	e.Auth.Wait()
	e.Mailer.mu.Lock()
	defer e.Mailer.mu.Unlock()
	sent := e.Mailer.sent
	e.Mailer.sent = nil
	return sent
}

// Letter is Letters for a test that expects exactly one, to the given address.
func (e *testEnv) Letter(to string) foxauth.Message {
	e.t.Helper()
	sent := e.Letters()
	if len(sent) != 1 || sent[0].To != to {
		e.t.Fatalf("letters = %+v, want one to %s", sent, to)
	}
	return sent[0]
}

func (e *testEnv) wantNoLetters() {
	e.t.Helper()
	if sent := e.Letters(); len(sent) != 0 {
		e.t.Fatalf("unexpected letters: %+v", sent)
	}
}

// countingStore counts the calls tests care about and can be told to fail.
type countingStore struct {
	foxauth.Store
	touches, expiredSweeps atomic.Int32
	failSessionUser        atomic.Bool
	afterPasswordHash      func() // if set, runs when PasswordHash has been read
	// If set, these run just before the call they name, for what may happen in between.
	beforeRegister, beforePasskeySession, beforeIdentitySession, beforeAddPasskey, beforeUpdatePasskey func()
}

func (s *countingStore) PasswordHash(ctx context.Context, userID string) (string, error) {
	hash, err := s.Store.PasswordHash(ctx, userID)
	if s.afterPasswordHash != nil {
		s.afterPasswordHash()
	}
	return hash, err
}

func (s *countingStore) AddPasskey(ctx context.Context, userID, passwordHash string, p foxauth.StoredPasskey) error {
	if s.beforeAddPasskey != nil {
		s.beforeAddPasskey()
	}
	return s.Store.AddPasskey(ctx, userID, passwordHash, p)
}

func (s *countingStore) UpdatePasskey(ctx context.Context, id string, credential []byte, lastUsed time.Time) error {
	if s.beforeUpdatePasskey != nil {
		s.beforeUpdatePasskey()
	}
	return s.Store.UpdatePasskey(ctx, id, credential, lastUsed)
}

func (s *countingStore) CreatePasskeySession(ctx context.Context, userID string, sess foxauth.Session, tokenHash []byte, passkeyID string) error {
	if s.beforePasskeySession != nil {
		s.beforePasskeySession()
	}
	return s.Store.CreatePasskeySession(ctx, userID, sess, tokenHash, passkeyID)
}

func (s *countingStore) CreateIdentitySession(ctx context.Context, userID string, sess foxauth.Session, tokenHash []byte, issuer, subject string) error {
	if s.beforeIdentitySession != nil {
		s.beforeIdentitySession()
	}
	return s.Store.CreateIdentitySession(ctx, userID, sess, tokenHash, issuer, subject)
}

func (s *countingStore) Register(ctx context.Context, u foxauth.NewUser, inviteHash []byte, ways foxauth.SignInWays) (foxauth.User, error) {
	if s.beforeRegister != nil {
		s.beforeRegister()
	}
	return s.Store.Register(ctx, u, inviteHash, ways)
}

func (s *countingStore) TouchSession(ctx context.Context, id string, lastSeen, expiresAt time.Time) error {
	s.touches.Add(1)
	return s.Store.TouchSession(ctx, id, lastSeen, expiresAt)
}

func (s *countingStore) DeleteExpired(ctx context.Context, now time.Time) error {
	s.expiredSweeps.Add(1)
	return s.Store.DeleteExpired(ctx, now)
}

func (s *countingStore) SessionUser(ctx context.Context, tokenHash []byte) (foxauth.Session, foxauth.User, error) {
	if s.failSessionUser.Load() {
		return foxauth.Session{}, foxauth.User{}, io.ErrUnexpectedEOF
	}
	return s.Store.SessionUser(ctx, tokenHash)
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
