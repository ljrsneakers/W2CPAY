package tenant

import "time"

const (
	DefaultListLimit = 50
	MaxListLimit     = 100
)

// Currency identifies an enabled pricing unit. Pricing currencies are
// independent from settlement assets and may be either FIAT or CRYPTO.
type Currency struct {
	Code string `json:"code"`
	Kind string `json:"kind"`
}

// Merchant contains only administrator-facing public metadata. Internal UUIDs
// are deliberately excluded from this transport-safe model.
type Merchant struct {
	MerchantNo             string    `json:"merchant_no"`
	Name                   string    `json:"name"`
	Status                 string    `json:"status"`
	Version                int64     `json:"version"`
	Timezone               string    `json:"timezone"`
	DefaultPricingCurrency Currency  `json:"default_pricing_currency"`
	DefaultMarkupBPS       int       `json:"default_markup_bps"`
	CreatedAt              time.Time `json:"created_at"`
	UpdatedAt              time.Time `json:"updated_at"`
}

// Store contains public Store metadata and its public parent reference.
type Store struct {
	MerchantNo             string    `json:"merchant_no"`
	StoreNo                string    `json:"store_no"`
	Name                   string    `json:"name"`
	Domain                 string    `json:"domain"`
	Status                 string    `json:"status"`
	Version                int64     `json:"version"`
	SuccessURL             string    `json:"success_url,omitempty"`
	CancelURL              string    `json:"cancel_url,omitempty"`
	LogoURL                string    `json:"logo_url,omitempty"`
	DefaultPricingCurrency Currency  `json:"default_pricing_currency"`
	MatchingMode           string    `json:"matching_mode"`
	InvoiceTTLSeconds      int       `json:"invoice_ttl_seconds"`
	LatePaymentWindowSecs  int       `json:"late_payment_window_seconds"`
	MarkupBPS              int       `json:"markup_bps"`
	CreatedAt              time.Time `json:"created_at"`
	UpdatedAt              time.Time `json:"updated_at"`
}

// APIKeyMetadata deliberately excludes every recoverable or derived secret
// value. Secret ciphertext, nonce, hash, and key version must never cross this
// reader boundary.
type APIKeyMetadata struct {
	MerchantNo        string     `json:"merchant_no"`
	StoreNo           string     `json:"store_no"`
	KeyID             string     `json:"key_id"`
	SecretFingerprint string     `json:"secret_fingerprint"`
	Permissions       []string   `json:"permissions"`
	AllowedIPs        []string   `json:"allowed_ips"`
	Status            string     `json:"status"`
	Version           int64      `json:"version"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`
	LastUsedAt        *time.Time `json:"last_used_at,omitempty"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// ListOptions uses the last public reference as an exclusive stable cursor.
// A zero Limit selects DefaultListLimit.
type ListOptions struct {
	Limit int
	After string
}

// Page is a cursor page. NextCursor is empty when no later item exists.
type Page[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// AuthorizationScope is the SQL-ready scope for one exact permission. UUIDs
// are authorization inputs only and are never returned in domain models.
// The unexported trust marker prevents callers outside this package from
// fabricating a Platform-wide repository capability.
type AuthorizationScope struct {
	PlatformAllowed bool
	MerchantIDs     []string
	trusted         bool
}
