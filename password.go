package foxauth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// What a password is refused for: under 10 characters or over 256 bytes.
var (
	ErrPasswordTooShort = errors.New("foxauth: password is too short")
	ErrPasswordTooLong  = errors.New("foxauth: password is too long")
)

const (
	minPasswordRunes = 10
	maxPasswordBytes = 256
)

// Parameters of new hashes (RFC 9106's second recommended option: Argon2id, 64 MiB, 3 passes, 4 lanes).
const (
	argonMemory  = 64 * 1024 // KiB
	argonTime    = 3
	argonThreads = 4
	saltLen      = 16
	keyLen       = 32
)

// Limits for hashes we did not make: a hostile or broken string must not
// make us allocate gigabytes or panic inside the argon2 package.
const (
	maxArgonMemory  = 256 * 1024 // KiB, 256 MiB
	maxArgonTime    = 10
	maxArgonThreads = 255
	minSaltLen      = 8
	maxSaltLen      = 64
	minKeyLen       = 16
	maxKeyLen       = 64
)

// hashSlots limits concurrent hashes. The worst case is 4 × 256 MiB when every
// slot checks a foreign hash at the allowed maximum, and 4 × 64 MiB for our own.
var hashSlots = make(chan struct{}, 4)

// acquireHashSlot waits for a slot, but not longer than ctx: a visitor who has left must not keep a
// place in the queue.
func acquireHashSlot(ctx context.Context) (release func(), err error) {
	select {
	case hashSlots <- struct{}{}:
		return func() { <-hashSlots }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("foxauth: wait to hash a password: %w", ctx.Err())
	}
}

// checkPolicy applies the password rules to the password as typed.
// The minimum counts characters, so a short password in a script with
// multi-byte letters is not accepted for its byte length.
func checkPolicy(password string) error {
	if len(password) > maxPasswordBytes {
		return ErrPasswordTooLong
	}
	if utf8.RuneCountInString(norm.NFC.String(password)) < minPasswordRunes {
		return ErrPasswordTooShort
	}
	return nil
}

// argonParams says how much work a hash costs.
type argonParams struct {
	memory, time uint32
	threads      uint8
}

// currentArgon is what every new hash is made with. A service cannot change it: a weak choice
// would not show until the database leaks.
func currentArgon() argonParams { return argonParams{argonMemory, argonTime, argonThreads} }

// hash returns the PHC string of an Argon2id hash. The password is
// NFC-normalised first, so the same text typed on another device matches.
func (p argonParams) hash(ctx context.Context, password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("foxauth: read random salt: %w", err)
	}
	release, err := acquireHashSlot(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	key := argon2.IDKey([]byte(norm.NFC.String(password)), salt, p.time, p.memory, p.threads, keyLen)
	return p.encode(salt, key), nil
}

// encode writes a hash as a PHC string.
func (p argonParams) encode(salt, key []byte) string {
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.memory, p.time, p.threads, enc.EncodeToString(salt), enc.EncodeToString(key))
}

// verify checks the password against a PHC string, whoever made it.
// outdated is true when the hash uses weaker or different parameters than
// p, so the caller can rehash after a successful sign-in.
// The error is errBadHash for a hash that cannot be read, or the context's if that ended
// before the password was checked. It never contains the hash or the password.
func (p argonParams) verify(ctx context.Context, hash, password string) (ok, outdated bool, err error) {
	params, salt, want, err := parseHash(hash)
	if err != nil {
		return false, false, err
	}
	release, err := acquireHashSlot(ctx)
	if err != nil {
		return false, false, err
	}
	defer release()
	got := argon2.IDKey([]byte(norm.NFC.String(password)), salt, params.time, params.memory, params.threads, uint32(len(want)))
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false, nil
	}
	return true, params != p || len(want) != keyLen, nil
}

var errBadHash = errors.New("foxauth: unreadable password hash")

func parseHash(hash string) (p argonParams, salt, key []byte, err error) {
	// "", "argon2id", "v=19", "m=..,t=..,p=..", salt, key
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return p, nil, nil, errBadHash
	}
	fields := strings.Split(parts[3], ",")
	if len(fields) != 3 {
		return p, nil, nil, errBadHash
	}
	m, okM := numField(fields[0], "m=", 1, maxArgonMemory)
	t, okT := numField(fields[1], "t=", 1, maxArgonTime)
	th, okP := numField(fields[2], "p=", 1, maxArgonThreads)
	if !okM || !okT || !okP {
		return p, nil, nil, errBadHash
	}
	enc := base64.RawStdEncoding
	salt, errS := enc.DecodeString(parts[4])
	key, errK := enc.DecodeString(parts[5])
	if errS != nil || errK != nil ||
		len(salt) < minSaltLen || len(salt) > maxSaltLen ||
		len(key) < minKeyLen || len(key) > maxKeyLen {
		return p, nil, nil, errBadHash
	}
	return argonParams{uint32(m), uint32(t), uint8(th)}, salt, key, nil
}

// numField reads "name=123" with the number in [lo, hi].
func numField(field, prefix string, lo, hi uint64) (uint64, bool) {
	s, found := strings.CutPrefix(field, prefix)
	if !found {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n < lo || n > hi {
		return 0, false
	}
	return n, true
}
