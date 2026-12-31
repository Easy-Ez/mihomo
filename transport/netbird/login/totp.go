package login

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	totpPeriod = 30 * time.Second
	totpModulo = 1_000_000
)

// decodeTOTPSecret decodes a base32 setup key as authenticator apps display it,
// so case, spaces, dashes and padding do not matter.
func decodeTOTPSecret(secret string) ([]byte, error) {
	secret = strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(strings.TrimSpace(secret)))
	if secret == "" {
		return nil, errors.New("empty TOTP secret")
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		// The base32 error only names an offset, but do not rely on that to keep the secret out of logs.
		return nil, errors.New("TOTP secret is not valid base32")
	}
	return key, nil
}

func totpStep(now time.Time) int64 {
	return now.Unix() / int64(totpPeriod/time.Second)
}

// totpCode returns the RFC 6238 code (SHA-1, 6 digits) of a time step.
func totpCode(key []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%totpModulo)
}
