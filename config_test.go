package foxauth_test

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

// stubStore satisfies Store; configuration tests never call it.
type stubStore struct{ foxauth.Store }

func TestNewRejects(t *testing.T) {
	good := func() foxauth.Config { return foxauth.Config{PublicURL: "https://example.com"} }
	tests := []struct {
		name  string
		edit  func(*foxauth.Config)
		field string
	}{
		{"empty PublicURL", func(c *foxauth.Config) { c.PublicURL = "" }, "PublicURL"},
		{"plain http", func(c *foxauth.Config) { c.PublicURL = "http://example.com" }, "PublicURL"},
		{"path in PublicURL", func(c *foxauth.Config) { c.PublicURL = "https://example.com/app" }, "PublicURL"},
		{"address no passkey can be bound to", func(c *foxauth.Config) { c.PublicURL = "https://192.0.2.1" }, "PublicURL"},
		{"host without a domain", func(c *foxauth.Config) { c.PublicURL = "https://intranet" }, "PublicURL"},
		{"host in another script", func(c *foxauth.Config) { c.PublicURL = "https://müller.example" }, "PublicURL"},
		{"unknown Identifier", func(c *foxauth.Config) { c.Identifier = "phone" }, "Identifier"},
		{"unknown Registration", func(c *foxauth.Config) { c.Registration = "friends" }, "Registration"},
		{"email and open without Mailer", func(c *foxauth.Config) {
			c.Identifier, c.Registration = foxauth.ByEmail, foxauth.Open
		}, "Mailer"},
		{"OIDC without Issuer", func(c *foxauth.Config) { c.OIDC = &foxauth.OIDCConfig{ClientID: "id"} }, "OIDC.Issuer"},
		{"OIDC without ClientID", func(c *foxauth.Config) {
			c.OIDC = &foxauth.OIDCConfig{Issuer: "https://idp.example.com"}
		}, "OIDC.ClientID"},
		{"OIDC without the openid scope", func(c *foxauth.Config) {
			c.OIDC = &foxauth.OIDCConfig{Issuer: "https://idp.example.com", ClientID: "id", Scopes: []string{"profile", "groups"}}
		}, "OIDC.Scopes"},
		{"OIDC over plain http", func(c *foxauth.Config) {
			c.OIDC = &foxauth.OIDCConfig{Issuer: "http://idp.example.com", ClientID: "id"}
		}, "OIDC.Issuer"},
		{"OIDC without a scheme", func(c *foxauth.Config) {
			c.OIDC = &foxauth.OIDCConfig{Issuer: "idp.example.com", ClientID: "id"}
		}, "OIDC.Issuer"},
		{"OIDC without a host", func(c *foxauth.Config) {
			c.OIDC = &foxauth.OIDCConfig{Issuer: "https:///app", ClientID: "id"}
		}, "OIDC.Issuer"},
		{"ClientIPHeader without TrustedProxies", func(c *foxauth.Config) { c.ClientIPHeader = "X-Real-IP" }, "ClientIPHeader"},
		{"negative SessionTTL", func(c *foxauth.Config) { c.SessionTTL = -time.Hour }, "SessionTTL"},
		{"negative InviteTTL", func(c *foxauth.Config) { c.InviteTTL = -time.Hour }, "InviteTTL"},
		{"negative ResetTTL", func(c *foxauth.Config) { c.ResetTTL = -time.Hour }, "ResetTTL"},
		{"negative ConfirmTTL", func(c *foxauth.Config) { c.ConfirmTTL = -time.Hour }, "ConfirmTTL"},
		{"Invite link without a slash", func(c *foxauth.Config) { c.Links.Invite = "invite" }, "Links.Invite"},
		{"Setup link to another site", func(c *foxauth.Config) { c.Links.Setup = "https://example.org/setup" }, "Links.Setup"},
		{"Reset link without a slash", func(c *foxauth.Config) { c.Links.Reset = "reset" }, "Links.Reset"},
		{"Confirm link without a slash", func(c *foxauth.Config) { c.Links.Confirm = "#confirm" }, "Links.Confirm"},
		{"AfterLogin that browsers read as a host", func(c *foxauth.Config) { c.Links.AfterLogin = "//example.org" }, "Links.AfterLogin"},
		{"Login that browsers read as a host", func(c *foxauth.Config) { c.Links.Login = "//login" }, "Links.Login"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := good()
			tt.edit(&cfg)
			_, err := foxauth.New(t.Context(), cfg, stubStore{})
			if err == nil {
				t.Fatal("New accepted the config")
			}
			if !strings.Contains(err.Error(), tt.field) {
				t.Fatalf("error %q does not name %s", err, tt.field)
			}
		})
	}
}

func TestNewAcceptsLocalhostOverHTTP(t *testing.T) {
	_, err := foxauth.New(t.Context(), foxauth.Config{PublicURL: "http://localhost:8080/"}, stubStore{})
	if err != nil {
		t.Fatal(err)
	}
}

// The issuer is compared with what the provider says, so it must stay exactly as it was given.
func TestNewAcceptsIssuers(t *testing.T) {
	for _, issuer := range []string{"https://idp.example.com/application/o/app/", "http://localhost:9000"} {
		a, err := foxauth.New(t.Context(), foxauth.Config{
			PublicURL: "https://example.com", OIDC: &foxauth.OIDCConfig{Issuer: issuer, ClientID: "id"},
		}, stubStore{})
		if err != nil {
			t.Errorf("%s: %v", issuer, err)
		} else if got := a.Config().OIDC.Issuer; got != issuer {
			t.Errorf("%s became %s", issuer, got)
		}
	}
}

func TestNewDefaults(t *testing.T) {
	cfg := foxauth.Config{
		PublicURL: "https://example.com/",
		OIDC:      &foxauth.OIDCConfig{Issuer: "https://idp.example.com", ClientID: "id"},
	}
	a, err := foxauth.New(t.Context(), cfg, stubStore{})
	if err != nil {
		t.Fatal(err)
	}
	got := a.Config()

	if got.PublicURL != "https://example.com" {
		t.Errorf("PublicURL = %q, want the trailing slash trimmed", got.PublicURL)
	}
	if got.Identifier != foxauth.ByUsername || got.Registration != foxauth.Closed {
		t.Errorf("Identifier, Registration = %q, %q", got.Identifier, got.Registration)
	}
	for name, pair := range map[string][2]time.Duration{
		"SessionTTL": {got.SessionTTL, 90 * 24 * time.Hour},
		"InviteTTL":  {got.InviteTTL, 7 * 24 * time.Hour},
		"ResetTTL":   {got.ResetTTL, 24 * time.Hour},
		"ConfirmTTL": {got.ConfirmTTL, 24 * time.Hour},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s = %v, want %v", name, pair[0], pair[1])
		}
	}
	wantLinks := foxauth.Links{Invite: "/invite", Setup: "/setup", Reset: "/reset", Confirm: "/confirm", AfterLogin: "/", Login: "/login"}
	if got.Links != wantLinks {
		t.Errorf("Links = %+v, want %+v", got.Links, wantLinks)
	}
	if got.OIDC.GroupsClaim != "groups" || strings.Join(got.OIDC.Scopes, " ") != "openid profile email" {
		t.Errorf("OIDC = %+v", got.OIDC)
	}
	if got.Logger == nil || got.Now == nil || got.MailText == nil {
		t.Error("Logger, Now and MailText must be filled in")
	}
	if cfg.OIDC.GroupsClaim != "" {
		t.Error("New changed the caller's OIDCConfig")
	}
}

// A caller that reuses its slices must not change whom a running service trusts.
func TestNewCopiesSlices(t *testing.T) {
	cfg := foxauth.Config{
		PublicURL:      "https://example.com",
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
		OIDC:           &foxauth.OIDCConfig{Issuer: "https://idp.example.com", ClientID: "id", Scopes: []string{"openid", "groups"}},
	}
	a, err := foxauth.New(t.Context(), cfg, stubStore{})
	if err != nil {
		t.Fatal(err)
	}
	cfg.TrustedProxies[0] = netip.MustParsePrefix("0.0.0.0/0")
	cfg.OIDC.Scopes[1] = "email"
	if got := a.Config().TrustedProxies[0].String(); got != "10.0.0.2/32" {
		t.Errorf("TrustedProxies became %s", got)
	}
	if got := a.Config().OIDC.Scopes[1]; got != "groups" {
		t.Errorf("Scopes became %s", got)
	}
}

func TestNewKeepsGivenValues(t *testing.T) {
	now := time.Unix(1_000, 0)
	cfg := foxauth.Config{
		PublicURL:  "https://example.com",
		SessionTTL: time.Minute,
		Links:      foxauth.Links{Reset: "/forgot"},
		Now:        func() time.Time { return now },
	}
	a, err := foxauth.New(t.Context(), cfg, stubStore{})
	if err != nil {
		t.Fatal(err)
	}
	got := a.Config()
	if got.SessionTTL != time.Minute || got.Links.Reset != "/forgot" || got.Links.Invite != "/invite" {
		t.Errorf("config = %+v", got)
	}
	if !got.Now().Equal(now) {
		t.Error("Now was replaced")
	}
}

func TestSecrets(t *testing.T) {
	if len(foxauth.NewID()) != 22 || len(foxauth.NewSecret()) != 43 { // 16 and 32 bytes, unpadded base64
		t.Error("unexpected id or secret length")
	}
	if foxauth.NewSecret() == foxauth.NewSecret() {
		t.Error("secrets repeat")
	}
	s := "secret"
	if h := foxauth.HashSecret(s); string(h) == s || len(h) != 32 || !bytes.Equal(h, foxauth.HashSecret(s)) {
		t.Errorf("hash = %x", h)
	}
	if got := foxauth.FragmentLink("https://example.com", "/reset", "abc"); got != "https://example.com/reset#token=abc" {
		t.Errorf("link = %q", got)
	}
}
