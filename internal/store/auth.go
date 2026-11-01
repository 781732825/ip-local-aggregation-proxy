package store

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Auth holds the console's login state: the password hash and the key used to sign
// session cookies.
type Auth struct{ s *Store }

// Auth returns the console-auth helper bound to this store.
func (s *Store) Auth() Auth { return Auth{s: s} }

// ErrBadPassword means the supplied password does not match.
var ErrBadPassword = errors.New("密码错误")

// IsPasswordSet reports whether an admin password has been configured.
//
// The empty-password case is a legitimate configuration (loopback listener, single
// user), so this is not an error condition -- but the caller must refuse to expose
// the console off-loopback without it.
func (a Auth) IsPasswordSet() (bool, error) {
	v, found, err := a.s.Meta(metaAdminPasswordHash)
	if err != nil {
		return false, err
	}
	return found && v != "", nil
}

// SetPassword hashes and stores a password.
//
// bcrypt rather than a bare SHA: the console can expose upstream proxy credentials,
// and this database sits on a desktop where it will be backed up and copied around.
// The cost is a few milliseconds on login, which is invisible.
func (a Auth) SetPassword(user, password string) error {
	if strings.TrimSpace(password) == "" {
		return errors.New("密码不能为空")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("生成密码哈希失败: %w", err)
	}
	if user == "" {
		user = "admin"
	}
	if err := a.s.SetMeta(metaAdminPasswordHash, string(hash)); err != nil {
		return err
	}
	if err := a.s.SetMeta(metaAdminUser, user); err != nil {
		return err
	}
	// A password change must invalidate existing sessions, otherwise an operator
	// who changes the password because it leaked would not actually evict whoever
	// already had a cookie.
	return a.s.SetMeta(metaSessionKey, randomKeyHex())
}

// User returns the configured console username, defaulting to "admin".
func (a Auth) User() string {
	v, found, err := a.s.Meta(metaAdminUser)
	if err != nil || !found || v == "" {
		return "admin"
	}
	return v
}

// Verify reports whether user/password are correct.
//
// A constant-time comparison happens inside bcrypt; comparing the username with
// == would leak nothing of value (it is displayed in the panel anyway), but the
// password path must never short-circuit.
func (a Auth) Verify(user, password string) error {
	hash, found, err := a.s.Meta(metaAdminPasswordHash)
	if err != nil {
		return err
	}
	if !found || hash == "" {
		return errors.New("尚未设置面板密码")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return ErrBadPassword
	}
	// The username is checked only after the password, so an attacker cannot
	// enumerate usernames by timing.
	if user != "" && !strings.EqualFold(user, a.User()) {
		return ErrBadPassword
	}
	return nil
}

// sessionKey returns the HMAC key, generating and storing one on first use.
func (a Auth) sessionKey() ([]byte, error) {
	v, found, err := a.s.Meta(metaSessionKey)
	if err != nil {
		return nil, err
	}
	if !found || v == "" {
		v = randomKeyHex()
		if err := a.s.SetMeta(metaSessionKey, v); err != nil {
			return nil, err
		}
	}
	return hex.DecodeString(v)
}

// SessionCookie mints a signed cookie value valid for ttl.
//
// A stateless signed token rather than a session table: there is one user, sessions
// are short, and a table would add a row write per request to a database whose
// single-connection design exists precisely to keep writes rare.
func (a Auth) SessionCookie(ttl time.Duration) (string, time.Time, error) {
	key, err := a.sessionKey()
	if err != nil {
		return "", time.Time{}, err
	}
	exp := time.Now().Add(ttl)
	payload := fmt.Sprintf("%d", exp.Unix())
	return payload + "." + sign(key, payload), exp, nil
}

// VerifyCookie checks a cookie value's signature and expiry.
func (a Auth) VerifyCookie(value string) error {
	idx := strings.LastIndex(value, ".")
	if idx <= 0 || idx == len(value)-1 {
		return errors.New("cookie 格式非法")
	}
	payload, sig := value[:idx], value[idx+1:]
	key, err := a.sessionKey()
	if err != nil {
		return err
	}
	want := sign(key, payload)
	// Constant-time: a byte-by-byte comparison of a MAC is the one place where a
	// timing difference is directly exploitable.
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return errors.New("cookie 签名无效")
	}
	var expUnix int64
	if _, err := fmt.Sscanf(payload, "%d", &expUnix); err != nil {
		return errors.New("cookie 内容非法")
	}
	if time.Now().Unix() > expUnix {
		return errors.New("登录已过期")
	}
	return nil
}

// InvalidateSessions rotates the signing key, which logs out every existing cookie.
func (a Auth) InvalidateSessions() error {
	return a.s.SetMeta(metaSessionKey, randomKeyHex())
}

func sign(key []byte, payload string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func randomKeyHex() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failing means the machine cannot mint a session key; there
		// is no safe fallback, so a panicking startup is more honest than a
		// predictable key.
		panic("无法生成会话密钥: " + err.Error())
	}
	return hex.EncodeToString(b)
}
