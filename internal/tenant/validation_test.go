package tenant

import (
	"fmt"
	"testing"
	"time"
)

func TestValidAPIKeyMetadataMirrorsV20CanonicalLifecycle(t *testing.T) {
	t.Parallel()

	base := func() APIKeyMetadata {
		createdAt := time.Date(2026, 7, 30, 1, 2, 3, 0, time.UTC)
		return APIKeyMetadata{
			MerchantNo:        "m_validation",
			StoreNo:           "s_validation",
			KeyID:             "w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			SecretFingerprint: "0123456789abcdef",
			Permissions:       []string{"payment_intent.create"},
			AllowedIPs:        []string{},
			Status:            "ACTIVE",
			Version:           1,
			CreatedAt:         createdAt,
			UpdatedAt:         createdAt,
		}
	}

	active := base()
	expiredAtReadTime := active.CreatedAt.Add(
		time.Minute + 123456*time.Microsecond,
	)
	active.ExpiresAt = &expiredAtReadTime
	if !validAPIKeyMetadata(active) {
		t.Fatal("ACTIVE metadata with a persisted expiry remains canonical")
	}

	revoked := base()
	revoked.Status = "REVOKED"
	revoked.Version = 2
	revokedAt := revoked.CreatedAt.Add(time.Minute)
	revoked.RevokedAt = &revokedAt
	revoked.UpdatedAt = revokedAt
	if !validAPIKeyMetadata(revoked) {
		t.Fatal("canonical REVOKED metadata was rejected")
	}

	tests := []struct {
		name   string
		mutate func(*APIKeyMetadata)
	}{
		{
			name: "legacy rotating status",
			mutate: func(item *APIKeyMetadata) {
				item.Status = "ROTATING"
			},
		},
		{
			name: "legacy expired status",
			mutate: func(item *APIKeyMetadata) {
				item.Status = "EXPIRED"
			},
		},
		{
			name: "wrong permission",
			mutate: func(item *APIKeyMetadata) {
				item.Permissions = []string{"invoice.read"}
			},
		},
		{
			name: "extra permission",
			mutate: func(item *APIKeyMetadata) {
				item.Permissions = []string{
					"payment_intent.create",
					"invoice.read",
				}
			},
		},
		{
			name: "nil allowed IP array",
			mutate: func(item *APIKeyMetadata) {
				item.AllowedIPs = nil
			},
		},
		{
			name: "too many allowed IPs",
			mutate: func(item *APIKeyMetadata) {
				item.AllowedIPs = make(
					[]string,
					maxAdminAPIKeyAllowedIPs+1,
				)
				for index := range item.AllowedIPs {
					item.AllowedIPs[index] = fmt.Sprintf(
						"10.0.%d.0/24",
						index,
					)
				}
			},
		},
		{
			name: "unsorted allowed IPs",
			mutate: func(item *APIKeyMetadata) {
				item.AllowedIPs = []string{
					"203.0.113.0/24",
					"192.0.2.0/24",
				}
			},
		},
		{
			name: "duplicate allowed IP",
			mutate: func(item *APIKeyMetadata) {
				item.AllowedIPs = []string{
					"192.0.2.0/24",
					"192.0.2.0/24",
				}
			},
		},
		{
			name: "host bits in allowed IP",
			mutate: func(item *APIKeyMetadata) {
				item.AllowedIPs = []string{"192.0.2.1/24"}
			},
		},
		{
			name: "mapped IPv6 allowed IP",
			mutate: func(item *APIKeyMetadata) {
				item.AllowedIPs = []string{"::ffff:192.0.2.0/120"}
			},
		},
		{
			name: "IPv4-compatible IPv6 allowed IP",
			mutate: func(item *APIKeyMetadata) {
				item.AllowedIPs = []string{"::c000:200/120"}
			},
		},
		{
			name: "ACTIVE version is not one",
			mutate: func(item *APIKeyMetadata) {
				item.Version = 2
			},
		},
		{
			name: "ACTIVE has revoked time",
			mutate: func(item *APIKeyMetadata) {
				revokedAt := item.CreatedAt
				item.RevokedAt = &revokedAt
			},
		},
		{
			name: "REVOKED version is below two",
			mutate: func(item *APIKeyMetadata) {
				item.Status = "REVOKED"
				revokedAt := item.CreatedAt
				item.RevokedAt = &revokedAt
			},
		},
		{
			name: "REVOKED has no revoked time",
			mutate: func(item *APIKeyMetadata) {
				item.Status = "REVOKED"
				item.Version = 2
			},
		},
		{
			name: "REVOKED version exceeds frozen lifecycle",
			mutate: func(item *APIKeyMetadata) {
				item.Status = "REVOKED"
				item.Version = 3
				revokedAt := item.CreatedAt.Add(time.Second)
				item.RevokedAt = &revokedAt
				item.UpdatedAt = revokedAt
			},
		},
		{
			name: "revoked time exceeds updated time",
			mutate: func(item *APIKeyMetadata) {
				item.Status = "REVOKED"
				item.Version = 2
				revokedAt := item.UpdatedAt.Add(time.Second)
				item.RevokedAt = &revokedAt
			},
		},
		{
			name: "expiry is not after creation",
			mutate: func(item *APIKeyMetadata) {
				expiresAt := item.CreatedAt
				item.ExpiresAt = &expiresAt
			},
		},
		{
			name: "expiry has nanosecond remainder",
			mutate: func(item *APIKeyMetadata) {
				expiresAt := item.CreatedAt.Add(
					time.Minute + 123456001*time.Nanosecond,
				)
				item.ExpiresAt = &expiresAt
			},
		},
		{
			name: "expiry is not UTC",
			mutate: func(item *APIKeyMetadata) {
				expiresAt := item.CreatedAt.Add(time.Minute).In(
					time.FixedZone("UTC-like", 0),
				)
				item.ExpiresAt = &expiresAt
			},
		},
		{
			name: "last used predates creation",
			mutate: func(item *APIKeyMetadata) {
				lastUsedAt := item.CreatedAt.Add(-time.Nanosecond)
				item.LastUsedAt = &lastUsedAt
			},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			item := base()
			test.mutate(&item)
			if validAPIKeyMetadata(item) {
				t.Fatalf("impossible API Key metadata accepted: %#v", item)
			}
		})
	}
}
