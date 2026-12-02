// Package webhookprotocol owns the wire-level Webhook protocol constants.
// The dated HTTP protocol version is intentionally distinct from the v1 HMAC
// signature scheme stored with a delivery attempt.
package webhookprotocol

const (
	Version             = "2026-07-28"
	HMACSHA256VersionV1 = "v1"
)
