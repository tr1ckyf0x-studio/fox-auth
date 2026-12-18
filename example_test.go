package foxauth_test

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
	"github.com/tr1ckyf0x-studio/fox-auth/sqlite"
)

// The start in the README is this function, so that the compiler checks it.
func Example() {
	ctx := context.Background()
	db, err := sql.Open("sqlite", "file:app.db?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		log.Fatal(err)
	}
	store, err := sqlite.New(ctx, db, sqlite.Options{})
	if err != nil {
		log.Fatal(err)
	}
	auth, err := foxauth.New(ctx, foxauth.Config{
		PublicURL:    "http://localhost:8080",
		Registration: foxauth.InviteOnly,
	}, store)
	if err != nil {
		log.Fatal(err)
	}
	if link, err := auth.SetupLink(ctx); err != nil {
		log.Fatal(err)
	} else if link != "" {
		log.Print("open this link to become the first admin: ", link)
	}

	mux := http.NewServeMux()
	mux.Handle("/api/auth/", auth.Handler())
	mux.Handle("/hello", auth.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := foxauth.UserFrom(r.Context())
		fmt.Fprintln(w, "Hello,", user.Username)
	})))
	log.Fatal(http.ListenAndServe("localhost:8080", auth.Middleware(mux)))
}

func TestReadmeStartIsTheExample(t *testing.T) {
	body := func(file, begin string) string {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		_, rest, found := strings.Cut(string(data), begin)
		text, _, closed := strings.Cut(rest, "\n}\n")
		if !found || !closed {
			t.Fatalf("no %q in %s", begin, file)
		}
		return text
	}
	if readme, example := body("README.md", "\nfunc main() {"), body("example_test.go", "\nfunc Example() {"); readme != example {
		t.Errorf("the README starts with\n%s\nand the example is\n%s", readme, example)
	}
}
