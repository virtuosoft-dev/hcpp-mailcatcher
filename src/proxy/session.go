package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	sasl "github.com/emersion/go-sasl"
	smtp "github.com/emersion/go-smtp"
)

// Backend is a go-smtp backend bound to one listener type.
type Backend struct {
	Resolver *Resolver
	RunDir   string
	Source   string // "unix" or "tcp"
}

func (b *Backend) NewSession(c *smtp.Conn) (smtp.Session, error) {
	s := &session{b: b, conn: c.Conn()}
	if b.Source == "unix" {
		if uid, err := UIDFromUnixConn(s.conn); err == nil {
			s.uid = uid
			s.haveUID = true
		}
	} else {
		client, ok1 := s.conn.RemoteAddr().(*net.TCPAddr)
		server, ok2 := s.conn.LocalAddr().(*net.TCPAddr)
		if ok1 && ok2 {
			if uid, err := UIDFromLoopbackTCP(client, server); err == nil {
				s.uid = uid
				s.haveUID = true
			}
		}
	}
	return s, nil
}

type session struct {
	b       *Backend
	conn    net.Conn
	uid     int
	haveUID bool

	user     string
	resolved bool

	from  string
	rcpts []string
}

// AuthMechanisms advertises PLAIN and LOGIN and accepts anything: clients such
// as NodeBB, Flarum and WordPress SMTP plugins insist on configuring
// credentials, but routing is decided by the process uid, not the password.
func (s *session) AuthMechanisms() []string {
	return []string{"PLAIN", "LOGIN"}
}

func (s *session) Auth(mech string) (sasl.Server, error) {
	switch strings.ToUpper(mech) {
	case "PLAIN":
		return sasl.NewPlainServer(func(identity, username, password string) error {
			return nil
		}), nil
	case "LOGIN":
		return &loginSASL{}, nil
	}
	return nil, errors.New("unsupported auth mechanism")
}

func (s *session) resolveUser(from string) error {
	if s.resolved {
		return nil
	}
	if s.haveUID {
		if u, err := s.b.Resolver.UserForUID(s.uid); err == nil {
			s.user = u
			s.resolved = true
			return nil
		}
	}
	// Fallback: envelope sender domain -> Hestia owner.
	if at := strings.LastIndexByte(from, '@'); at >= 0 {
		dom := from[at+1:]
		dom = strings.TrimRight(dom, "> ")
		if u := s.b.Resolver.UserForDomain(dom); u != "" {
			s.user = u
			s.resolved = true
			return nil
		}
	}
	return fmt.Errorf("cannot determine Hestia user (uid %d, sender %q)", s.uid, from)
}

func stripAddr(from string) string {
	from = strings.TrimSpace(from)
	if i := strings.LastIndexByte(from, '<'); i >= 0 {
		if j := strings.LastIndexByte(from, '>'); j > i {
			return strings.TrimSpace(from[i+1 : j])
		}
	}
	return from
}

func (s *session) Mail(from string, opts *smtp.MailOptions) error {
	s.from = stripAddr(from)
	if err := s.resolveUser(s.from); err != nil {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "mailcatcher: " + err.Error()}
	}
	return nil
}

func (s *session) Rcpt(to string, opts *smtp.RcptOptions) error {
	if len(s.rcpts) >= 200 {
		return &smtp.SMTPError{Code: 452, Message: "mailcatcher: too many recipients"}
	}
	s.rcpts = append(s.rcpts, stripAddr(to))
	return nil
}

func (s *session) Data(r io.Reader) error {
	if err := s.resolveUser(s.from); err != nil {
		return &smtp.SMTPError{Code: 550, Message: "mailcatcher: " + err.Error()}
	}
	up, err := s.b.connectMailbox(s.user)
	if err != nil {
		return &smtp.SMTPError{Code: 451, Message: "mailcatcher: mailbox unavailable: " + err.Error()}
	}
	defer up.Close()

	cl := smtp.NewClient(up)
	defer cl.Close()
	if err := cl.Hello("localhost"); err != nil {
		return &smtp.SMTPError{Code: 451, Message: "mailcatcher: upstream helo: " + err.Error()}
	}
	if err := cl.Mail(s.from, nil); err != nil {
		return &smtp.SMTPError{Code: 451, Message: "mailcatcher: upstream mail: " + err.Error()}
	}
	for _, rc := range s.rcpts {
		if err := cl.Rcpt(rc, nil); err != nil {
			return &smtp.SMTPError{Code: 451, Message: "mailcatcher: upstream rcpt: " + err.Error()}
		}
	}
	w, err := cl.Data()
	if err != nil {
		return &smtp.SMTPError{Code: 451, Message: "mailcatcher: upstream data: " + err.Error()}
	}
	if _, err := io.Copy(w, r); err != nil {
		_ = w.Close()
		return &smtp.SMTPError{Code: 451, Message: "mailcatcher: upstream copy: " + err.Error()}
	}
	if err := w.Close(); err != nil {
		return &smtp.SMTPError{Code: 451, Message: "mailcatcher: upstream commit: " + err.Error()}
	}
	_ = cl.Quit()
	log.Printf("delivered mail from %q to %s for %s (%d rcpt)", s.from, s.user, s.b.Source, len(s.rcpts))
	s.Reset()
	return nil
}

func (s *session) Reset() {
	s.from = ""
	s.rcpts = nil
}

func (s *session) Logout() error {
	return nil
}

// connectMailbox dials the user's Mailpit SMTP socket, starting the per-user
// instance on demand (first mail after boot).
func (b *Backend) connectMailbox(user string) (net.Conn, error) {
	sock := filepath.Join(b.RunDir, user, "smtp.sock")
	if c, err := net.DialTimeout("unix", sock, 2*time.Second); err == nil {
		return c, nil
	}
	unit := "hcpp-mailcatcher@" + user + ".service"
	if err := exec.Command("systemctl", "start", "--no-block", unit).Run(); err != nil {
		// --no-block returns quickly; fall through to the polling loop
		log.Printf("systemctl start %s: %v", unit, err)
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("unix", sock, time.Second); err == nil {
			return c, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return nil, errors.New("timed out waiting for " + sock)
}

// loginSASL implements the AUTH LOGIN exchange and accepts any credentials.
type loginSASL struct {
	step int
}

func (l *loginSASL) Next(response []byte) ([]byte, bool, error) {
	switch l.step {
	case 0:
		l.step = 1
		if response == nil {
			return []byte("Username:"), false, nil
		}
		// client sent an initial username response
		l.step = 2
		return []byte("Password:"), false, nil
	case 1:
		l.step = 2
		return []byte("Password:"), false, nil
	default:
		l.step = 3
		return nil, true, nil
	}
}
