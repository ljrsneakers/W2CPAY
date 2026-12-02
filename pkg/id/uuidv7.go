// Package id creates opaque, time-sortable UUIDv7 identifiers.
package id

import "github.com/w2cpay/w2c-crypto-pay/pkg/secureid"

// NewUUIDv7 returns an RFC 9562 UUIDv7 using cryptographically secure random
// bits. The identifier is sortable by its millisecond timestamp but remains
// unsuitable as an authorization secret.
func NewUUIDv7() (string, error) {
	return secureid.New().UUIDv7()
}
