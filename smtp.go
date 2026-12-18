package foxauth

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// SMTPConfig is a mail server that accepts letters for delivery.
type SMTPConfig struct {
	Addr string // "mail.example.com:587"; port 465 means TLS from the start, any other STARTTLS
	// Username and Password are both empty for a server that asks for none.
	Username, Password string
	From               string // "noreply@example.com" or "Example <noreply@example.com>"
}

type smtpMailer struct {
	addr, host  string
	implicitTLS bool
	auth        smtp.Auth // nil: none
	from        *mail.Address
	tls         *tls.Config
	dial        func(ctx context.Context, network, addr string) (net.Conn, error)
}

// NewSMTPMailer returns a Mailer that hands letters to an SMTP server. The connection is always
// encrypted and the server's certificate always checked: a letter holds a link that opens an
// account. It does not connect yet, so a wrong password shows only with the first letter.
func NewSMTPMailer(c SMTPConfig) (Mailer, error) {
	host, port, err := net.SplitHostPort(c.Addr)
	if err != nil {
		return nil, fmt.Errorf("foxauth: SMTP Addr: %w", err)
	}
	if n, err := strconv.ParseUint(port, 10, 16); host == "" || err != nil || n == 0 {
		return nil, fmt.Errorf("foxauth: SMTP Addr %q must be a host and a port number", c.Addr)
	}
	from, err := parseMailbox(c.From)
	if err != nil {
		return nil, fmt.Errorf("foxauth: SMTP From: %w", err)
	}
	m := &smtpMailer{
		addr:        c.Addr,
		host:        host,
		implicitTLS: port == "465",
		from:        from,
		tls:         &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		dial:        new(net.Dialer).DialContext,
	}
	switch {
	case c.Username != "" && c.Password != "":
		m.auth = smtp.PlainAuth("", c.Username, c.Password, host)
	case c.Username != "": // half of the credentials is a mistake in the settings, not a wish
		return nil, errors.New("foxauth: SMTP Username is set but Password is empty")
	case c.Password != "":
		return nil, errors.New("foxauth: SMTP Password is set but Username is empty")
	}
	return m, nil
}

// parseMailbox reads "a@example.com" or "Name <a@example.com>". A line break would start a new
// header, so it is refused here and not left to how strict the parser happens to be.
func parseMailbox(s string) (*mail.Address, error) {
	if hasLineBreak(s) {
		return nil, errors.New("line break in an address")
	}
	addr, err := mail.ParseAddress(s)
	if err != nil {
		return nil, err
	}
	if !isASCII(addr.Address) { // it would need a server with SMTPUTF8
		return nil, errors.New("an address must be ASCII")
	}
	return addr, nil
}

func hasLineBreak(s string) bool { return strings.ContainsAny(s, "\r\n") }

func (m *smtpMailer) Send(ctx context.Context, msg Message) error {
	to, err := parseMailbox(msg.To)
	if err != nil {
		return fmt.Errorf("foxauth: letter's To: %w", err)
	}
	if hasLineBreak(msg.Subject) {
		return errors.New("foxauth: line break in a letter's Subject")
	}
	letter, err := m.compose(to, msg)
	if err != nil {
		return fmt.Errorf("foxauth: write letter: %w", err)
	}

	err = m.transmit(ctx, to.Address, letter)
	if err != nil && ctx.Err() != nil {
		// What the connection says then ("i/o timeout") is only how we interrupted it.
		return fmt.Errorf("foxauth: send letter: %w (%v)", ctx.Err(), err)
	}
	if err != nil {
		return fmt.Errorf("foxauth: send letter: %w", err)
	}
	return nil
}

// compose builds the letter: headers, an empty line and the text as quoted-printable, which
// keeps every line short and ASCII, whatever the text is.
func (m *smtpMailer) compose(to *mail.Address, msg Message) ([]byte, error) {
	_, domain, _ := strings.Cut(m.from.Address, "@")
	var b bytes.Buffer
	for _, h := range [][2]string{
		{"From", m.from.String()},
		{"To", to.String()},
		{"Subject", mime.QEncoding.Encode("utf-8", msg.Subject)},
		{"Date", time.Now().Format(time.RFC1123Z)},
		{"Message-ID", "<" + newID() + "@" + domain + ">"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
	} {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	b.WriteString("\r\n")
	w := quotedprintable.NewWriter(&b)
	if _, err := w.Write([]byte(msg.Text)); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// transmit gives the letter to the server. Nothing but the greeting is exchanged before TLS.
func (m *smtpMailer) transmit(ctx context.Context, to string, letter []byte) error {
	conn, err := m.dial(ctx, "tcp", m.addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	// net/smtp knows nothing of contexts: when ctx ends, a deadline in the past ends whatever
	// read or write is waiting.
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	stream := conn
	if m.implicitTLS {
		stream = tls.Client(conn, m.tls)
	}
	client, err := smtp.NewClient(stream, m.host)
	if err != nil {
		return err
	}
	if err := client.Hello("localhost"); err != nil { // net/smtp's own default, but with its error
		return err
	}
	if !m.implicitTLS {
		// A server, or somebody in between, that does not offer TLS gets nothing from us.
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("server does not offer STARTTLS")
		}
		if err := client.StartTLS(m.tls); err != nil {
			return err
		}
	}
	if m.auth != nil {
		if err := client.Auth(m.auth); err != nil {
			return err
		}
	}
	if err := client.Mail(m.from.Address); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(letter); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	_ = client.Quit() // the server has taken the letter, so a bad goodbye changes nothing
	return nil
}
