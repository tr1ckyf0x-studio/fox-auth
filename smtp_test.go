package foxauth_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http/httptest"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"

	foxauth "github.com/tr1ckyf0x-studio/fox-auth"
)

const smtpPassword = "smtp secret"

// fakeSMTP is a mail server that speaks just enough of the protocol and remembers every line
// it was sent, with or without TLS.
type fakeSMTP struct {
	addr string // where it really listens, always on 127.0.0.1
	cert *x509.Certificate

	starttls bool // offers STARTTLS
	implicit bool // speaks TLS from the first byte, as on port 465
	silent   bool // accepts the connection and never says a word
	maxTLS   uint16
	tlsCert  tls.Certificate

	mu     sync.Mutex
	lines  []string // commands, and the lines of the letter
	letter string
	tlsOn  bool // the letter came over TLS
}

func newFakeSMTP(t *testing.T, tweak func(*fakeSMTP)) *fakeSMTP {
	t.Helper()
	// httptest has a certificate for 127.0.0.1 and example.com ready.
	web := httptest.NewTLSServer(nil)
	web.Close()
	s := &fakeSMTP{starttls: true, cert: web.Certificate(), tlsCert: web.TLS.Certificates[0]}
	if tweak != nil {
		tweak(s)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.addr = ln.Addr().String()
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { defer conn.Close(); s.serve(conn) })
		}
	})
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	return s
}

func (s *fakeSMTP) serve(conn net.Conn) {
	config := &tls.Config{Certificates: []tls.Certificate{s.tlsCert}, MaxVersion: s.maxTLS}
	overTLS := s.implicit
	if s.implicit {
		conn = tls.Server(conn, config)
	}
	if s.silent {
		io.Copy(io.Discard, conn) // until the client gives up
		return
	}
	in := bufio.NewReader(conn)
	say := func(line string) { io.WriteString(conn, line+"\r\n") }
	say("220 fake ESMTP")
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		s.mu.Lock()
		s.lines = append(s.lines, line)
		s.mu.Unlock()
		switch verb, _, _ := strings.Cut(strings.ToUpper(line), " "); verb {
		case "EHLO":
			if s.starttls && !overTLS {
				say("250-fake\r\n250 STARTTLS")
			} else {
				say("250-fake\r\n250 AUTH PLAIN")
			}
		case "STARTTLS":
			say("220 go on")
			conn = tls.Server(conn, config)
			in = bufio.NewReader(conn)
			overTLS = true
		case "AUTH":
			say("235 welcome")
		case "DATA":
			say("354 go on")
			var b strings.Builder
			for {
				l, err := in.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			s.mu.Lock()
			s.letter, s.tlsOn = b.String(), overTLS
			s.mu.Unlock()
			say("250 taken")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

// saw says whether any line the server was sent contains s.
func (s *fakeSMTP) saw(part string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Contains(strings.Join(s.lines, "\n"), part)
}

// mailer makes the real mailer for this server. Its address is addr, but connections go to the
// fake, whose certificate is trusted if trust is true.
func (s *fakeSMTP) mailer(t *testing.T, addr string, trust bool, tweak func(*foxauth.SMTPConfig)) foxauth.Mailer {
	t.Helper()
	cfg := foxauth.SMTPConfig{Addr: addr, Username: "fox", Password: smtpPassword, From: "Fox Den <noreply@example.com>"}
	if tweak != nil {
		tweak(&cfg)
	}
	m, err := foxauth.NewSMTPMailer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if trust {
		roots.AddCert(s.cert)
	}
	foxauth.RouteSMTP(m, s.addr, roots)
	return m
}

var plainAuth = base64.StdEncoding.EncodeToString([]byte("\x00fox\x00" + smtpPassword))

func TestSMTPSends(t *testing.T) {
	text := "Здравствуйте!\n\n.a line that starts with a dot\n" +
		"http://localhost/confirm#token=" + strings.Repeat("x", 80) + "\n"
	for name, c := range map[string]struct {
		addr  string
		tweak func(*fakeSMTP)
	}{
		"STARTTLS":                  {"example.com:587", nil},
		"TLS from the start on 465": {"example.com:465", func(s *fakeSMTP) { s.implicit, s.starttls = true, false }},
	} {
		t.Run(name, func(t *testing.T) {
			s := newFakeSMTP(t, c.tweak)
			m := s.mailer(t, c.addr, true, nil)
			err := m.Send(t.Context(), foxauth.Message{To: "cat@example.org", Subject: "Привет от Fox Den", Text: text})
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"AUTH PLAIN " + plainAuth, "MAIL FROM:<noreply@example.com>", "RCPT TO:<cat@example.org>"} {
				if !s.saw(want) {
					t.Errorf("the server did not get %q", want)
				}
			}
			if !s.tlsOn {
				t.Error("the letter went without TLS")
			}

			got, err := mail.ReadMessage(strings.NewReader(s.letter))
			if err != nil {
				t.Fatalf("%v in %q", err, s.letter)
			}
			if subject, err := new(mime.WordDecoder).DecodeHeader(got.Header.Get("Subject")); err != nil || subject != "Привет от Fox Den" {
				t.Errorf("Subject = %q, %v", subject, err)
			}
			for i := range len(s.letter) {
				if s.letter[i] >= 0x80 {
					t.Fatal("the letter holds bytes that are not ASCII")
				}
			}
			if date, err := got.Header.Date(); err != nil || time.Since(date).Abs() > time.Hour {
				t.Errorf("Date = %v, %v", date, err)
			}
			if id := got.Header.Get("Message-ID"); !strings.HasPrefix(id, "<") || !strings.HasSuffix(id, "@example.com>") || len(id) < 30 {
				t.Errorf("Message-ID = %q", id)
			}
			for header, want := range map[string]string{
				"From": `"Fox Den" <noreply@example.com>`, "To": "<cat@example.org>", "MIME-Version": "1.0",
				"Content-Type": "text/plain; charset=utf-8", "Content-Transfer-Encoding": "quoted-printable",
			} {
				if got := got.Header.Get(header); got != want {
					t.Errorf("%s = %q, want %q", header, got, want)
				}
			}
			body, err := io.ReadAll(quotedprintable.NewReader(got.Body))
			if err != nil || strings.ReplaceAll(string(body), "\r\n", "\n") != text {
				t.Errorf("body = %q, %v", body, err)
			}
		})
	}
}

// Without TLS anybody on the way could read the password and the links in the letters.
func TestSMTPRefusesPlainText(t *testing.T) {
	s := newFakeSMTP(t, func(s *fakeSMTP) { s.starttls = false })
	// 127.0.0.1 on purpose: net/smtp itself is content with a plain connection to localhost.
	err := s.mailer(t, "127.0.0.1:587", true, nil).Send(t.Context(), foxauth.Message{To: "cat@example.org", Subject: "s", Text: "t"})
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("got %v", err)
	}
	if s.saw("AUTH") || s.saw("MAIL") || s.saw(plainAuth) {
		t.Errorf("sent without TLS: %q", s.lines)
	}
}

func TestSMTPChecksTheServer(t *testing.T) {
	for name, c := range map[string]struct {
		addr  string
		trust bool
		tweak func(*fakeSMTP)
	}{
		"unknown authority":        {"example.com:587", false, nil},
		"another name":             {"mail.example.net:587", true, nil},
		"another name on 465":      {"mail.example.net:465", true, func(s *fakeSMTP) { s.implicit = true }},
		"TLS older than 1.2":       {"example.com:587", true, func(s *fakeSMTP) { s.maxTLS = tls.VersionTLS11 }},
		"plain text on port 465":   {"example.com:465", true, nil},
		"old TLS from the start":   {"example.com:465", true, func(s *fakeSMTP) { s.implicit, s.maxTLS = true, tls.VersionTLS11 }},
		"unknown authority on 465": {"example.com:465", false, func(s *fakeSMTP) { s.implicit = true }},
	} {
		t.Run(name, func(t *testing.T) {
			s := newFakeSMTP(t, c.tweak)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := s.mailer(t, c.addr, c.trust, nil).Send(ctx, foxauth.Message{To: "cat@example.org", Subject: "s", Text: "t"}); err == nil {
				t.Fatal("the letter was sent")
			}
			if s.saw("AUTH") || s.saw("MAIL") {
				t.Errorf("sent to a server that is not the right one: %q", s.lines)
			}
		})
	}
}

func TestSMTPWithoutCredentials(t *testing.T) {
	s := newFakeSMTP(t, nil)
	m := s.mailer(t, "example.com:25", true, func(c *foxauth.SMTPConfig) { c.Username, c.Password = "", "" })
	if err := m.Send(t.Context(), foxauth.Message{To: "cat@example.org", Subject: "s", Text: "t"}); err != nil {
		t.Fatal(err)
	}
	if s.saw("AUTH ") {
		t.Error("it authenticated")
	}
	if s.letter == "" {
		t.Error("no letter")
	}
}

// A line break would let whoever chose the value add headers or recipients of their own.
func TestSMTPRefusesLineBreaks(t *testing.T) {
	s := newFakeSMTP(t, nil)
	m := s.mailer(t, "example.com:587", true, nil)
	for _, msg := range []foxauth.Message{
		{To: "cat@example.org\r\nBcc: dog@example.org", Subject: "s"},
		{To: "cat@example.org\n", Subject: "s"},
		{To: "cat@example.org", Subject: "s\r\nBcc: dog@example.org"},
		{To: "cat@example.org", Subject: "s\nx"},
		{To: "cat@example.org", Subject: "s\rx"},
		{To: "", Subject: "s"},
		{To: "nope", Subject: "s"},
	} {
		if err := m.Send(t.Context(), msg); err == nil {
			t.Errorf("sent %+v", msg)
		}
	}
	if s.saw("EHLO") {
		t.Error("it connected before looking at the letter")
	}
}

func TestSMTPRespectsTheDeadline(t *testing.T) {
	for _, addr := range []string{"example.com:587", "example.com:465"} {
		t.Run(addr, func(t *testing.T) {
			s := newFakeSMTP(t, func(s *fakeSMTP) { s.silent = true })
			m := s.mailer(t, addr, true, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			err := m.Send(ctx, foxauth.Message{To: "cat@example.org", Subject: "s", Text: "t"})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestNewSMTPMailerRefuses(t *testing.T) {
	good := foxauth.SMTPConfig{Addr: "mail.example.com:587", From: "noreply@example.com"}
	if _, err := foxauth.NewSMTPMailer(good); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		edit  func(*foxauth.SMTPConfig)
		field string
	}{
		"no address":        {func(c *foxauth.SMTPConfig) { c.Addr = "" }, "Addr"},
		"no port":           {func(c *foxauth.SMTPConfig) { c.Addr = "mail.example.com" }, "Addr"},
		"empty port":        {func(c *foxauth.SMTPConfig) { c.Addr = "mail.example.com:" }, "Addr"},
		"no host":           {func(c *foxauth.SMTPConfig) { c.Addr = ":587" }, "Addr"},
		"port not a number": {func(c *foxauth.SMTPConfig) { c.Addr = "mail.example.com:smtp" }, "Addr"},
		"no From":           {func(c *foxauth.SMTPConfig) { c.From = "" }, "From"},
		"From not address":  {func(c *foxauth.SMTPConfig) { c.From = "Fox Den" }, "From"},
		"From with a break": {func(c *foxauth.SMTPConfig) { c.From = "noreply@example.com\r\nBcc: x@example.com" }, "From"},
		"From ends in one":  {func(c *foxauth.SMTPConfig) { c.From = "noreply@example.com\n" }, "From"},
		"only a username":   {func(c *foxauth.SMTPConfig) { c.Username = "fox" }, "Password"},
		"only a password":   {func(c *foxauth.SMTPConfig) { c.Password = smtpPassword }, "Username"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := good
			c.edit(&cfg)
			_, err := foxauth.NewSMTPMailer(cfg)
			if err == nil || !strings.Contains(err.Error(), c.field) {
				t.Fatalf("got %v, want an error about %s", err, c.field)
			}
			if strings.Contains(err.Error(), smtpPassword) {
				t.Error("the error holds the password")
			}
		})
	}
}
