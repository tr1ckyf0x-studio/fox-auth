// Example is a small service that signs people in with foxauth and adds what is its own: which apps
// each person may use, decided by the invite they came with. It has no pages, only an API. The
// README says how to try it.
package main

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "modernc.org/sqlite"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Getenv, slog.Default()); err != nil {
		slog.Error("example stopped", "error", err)
		os.Exit(1)
	}
}

// run is the whole service, until ctx ends. It is apart from main so that a test can start it.
func run(ctx context.Context, getenv func(string) string, log *slog.Logger) error {
	// SQLite has one writer at a time: busy_timeout makes the others wait instead of failing.
	db, err := sql.Open("sqlite", "file:"+cmp.Or(getenv("DATABASE"), "example.db")+
		"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		return err
	}
	defer db.Close()
	store, err := sqlite.New(ctx, db, sqlite.Options{OnRegister: grantApps}) // runs the library's migrations
	if err != nil {
		return err
	}
	if err := migrate(ctx, db); err != nil { // and these are the service's own
		return err
	}

	cfg := foxauth.Config{
		PublicURL:    cmp.Or(getenv("PUBLIC_URL"), "http://localhost:8080"),
		Registration: foxauth.InviteOnly,
		Logger:       log,
	}
	if issuer := getenv("OIDC_ISSUER"); issuer != "" {
		cfg.OIDC = &foxauth.OIDCConfig{
			Name: "Single sign-on", Issuer: issuer,
			ClientID: getenv("OIDC_CLIENT_ID"), ClientSecret: getenv("OIDC_CLIENT_SECRET"),
		}
	}
	if addr := getenv("SMTP_ADDR"); addr != "" {
		cfg.Mailer, err = foxauth.NewSMTPMailer(foxauth.SMTPConfig{
			Addr: addr, From: getenv("SMTP_FROM"),
			Username: getenv("SMTP_USERNAME"), Password: getenv("SMTP_PASSWORD"),
		})
		if err != nil {
			return err
		}
	}
	auth, err := foxauth.New(ctx, cfg, store)
	if err != nil {
		return err
	}
	defer auth.Wait() // letters under way still need the database, which closes after this

	mux := http.NewServeMux()
	mux.Handle("/api/auth/", auth.Handler())
	mux.Handle("GET /api/apps", auth.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := foxauth.UserFrom(r.Context()) // RequireUser has checked
		answer(w, db.QueryRowContext(r.Context(), `SELECT json_group_array(app) FROM app_access WHERE user_id = ?`, user.ID))
	})))
	mux.Handle("GET /api/access", auth.RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer(w, db.QueryRowContext(r.Context(), `SELECT json_group_array(json_object('user_id', user_id, 'app', app)) FROM app_access`))
	})))

	// Until there is an admin, whoever opens this link becomes one, so it goes where only the operator looks.
	link, err := auth.SetupLink(ctx)
	if err != nil {
		return err
	}
	if link != "" {
		log.Info("open this link to become the first admin", "link", link)
	}

	listener, err := net.Listen("tcp", cmp.Or(getenv("LISTEN"), "localhost:8080"))
	if err != nil {
		return err
	}
	log.Info("listening", "address", listener.Addr().String())
	// Middleware goes around everything: it finds out who is there and refuses cross-site requests.
	server := &http.Server{Handler: auth.Middleware(mux), ReadHeaderTimeout: 10 * time.Second}
	failed := make(chan error, 1)
	go func() { failed <- server.Serve(listener) }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	// Requests under way may finish. ctx has ended, so their deadline needs a context of its own.
	deadline, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return server.Shutdown(deadline)
}

// migrate counts the service's migrations in PRAGMA user_version, which foxauth never touches: it
// counts its own in the table auth_schema.
func migrate(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version < 1 {
		// Deleting an account takes its rows along, as long as the DSN switches foreign keys on.
		if _, err := tx.ExecContext(ctx, `CREATE TABLE app_access (
			user_id TEXT NOT NULL REFERENCES auth_users (id) ON DELETE CASCADE,
			app     TEXT NOT NULL,
			PRIMARY KEY (user_id, app)
		); PRAGMA user_version = 1`); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// grantApps stores what an invite grants, such as {"apps": ["demo"]}. It runs in the transaction that
// makes the account: if it fails there is no account, and the invite stays unused.
func grantApps(ctx context.Context, tx *sql.Tx, user foxauth.User, inviteData json.RawMessage) error {
	if inviteData == nil { // the first admin's link, or an invite that grants nothing
		return nil
	}
	var grant struct{ Apps []string }
	if err := json.Unmarshal(inviteData, &grant); err != nil {
		return err
	}
	for _, app := range grant.Apps {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO app_access (user_id, app) VALUES (?, ?)`, user.ID, app); err != nil {
			return err
		}
	}
	return nil
}

// answer sends the one value of row, which is JSON already.
func answer(w http.ResponseWriter, row *sql.Row) {
	var data string
	if err := row.Scan(&data); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, data)
}
