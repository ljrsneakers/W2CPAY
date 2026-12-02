package tenant

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPostgresAdminAPIKeyWriteRepositoryResolvesScopedParent(t *testing.T) {
	queryer := &adminWritePGQueryerStub{
		queryRow: func(
			_ context.Context,
			sql string,
			args ...any,
		) pgx.Row {
			normalized := strings.Join(strings.Fields(sql), " ")
			if !strings.Contains(normalized, "FROM merchant.merchants AS merchant") ||
				strings.Contains(normalized, "secret_ciphertext") ||
				len(args) != 4 {
				t.Fatalf("unsafe parent resolution: %s args=%#v", sql, args)
			}
			return postgresRowFunc(func(dest ...any) error {
				return assignAdminAPIKeyScan(
					dest,
					adminAPIKeyTestMerchantID,
					adminAPIKeyTestStoreID,
					"m_test",
					"s_test",
					"ACTIVE",
					"ACTIVE",
				)
			})
		},
	}
	repository, err := NewPostgresAdminAPIKeyWriteRepository(queryer)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := repository.ResolveAPIKeyParent(
		context.Background(),
		AuthorizationScope{PlatformAllowed: true, trusted: true},
		"m_test",
		"s_test",
	)
	if err != nil || parent.MerchantID != adminAPIKeyTestMerchantID ||
		parent.StoreID != adminAPIKeyTestStoreID {
		t.Fatalf("parent=%#v error=%v", parent, err)
	}
}

func TestPostgresAdminAPIKeyWriteRepositoryUsesOnlyCreateWrapper(t *testing.T) {
	command := validAdminAPIKeyRepositoryTestCommand()
	var checkedArguments bool
	queryer := &adminWritePGQueryerStub{
		queryRow: func(
			_ context.Context,
			sql string,
			args ...any,
		) pgx.Row {
			normalized := strings.Join(strings.Fields(sql), " ")
			if !strings.Contains(
				normalized,
				"FROM merchant.create_admin_api_key(",
			) ||
				strings.Contains(normalized, "INSERT ") ||
				strings.Contains(normalized, "UPDATE ") ||
				strings.Contains(normalized, "DELETE ") {
				t.Fatalf("repository bypassed create wrapper:\n%s", sql)
			}
			if len(args) != 26 ||
				args[8] != command.MerchantID ||
				args[9] != command.StoreID ||
				args[10] != command.APIKeyID ||
				args[11] != command.IssuanceID ||
				args[12] != command.KeyID ||
				args[15] != command.EnvelopeVersion ||
				args[16] != command.SecretKeyVersion ||
				args[18] != command.SecretFingerprint {
				t.Fatalf("unexpected create arguments: %#v", args)
			}
			if !bytes.Equal(args[13].([]byte), command.SecretCiphertext) ||
				!bytes.Equal(args[14].([]byte), command.SecretNonce) ||
				!bytes.Equal(args[17].([]byte), command.SecretHash) {
				t.Fatal("encrypted persistence material mismatch")
			}
			checkedArguments = true
			item := validAdminAPIKeyCreatedMetadata(command, command.KeyID)
			return postgresRowFunc(func(dest ...any) error {
				return assignAdminAPIKeyScan(
					dest,
					"CREATED",
					false,
					command.IssuanceID,
					item.MerchantNo,
					item.StoreNo,
					item.KeyID,
					item.SecretFingerprint,
					item.Permissions,
					item.AllowedIPs,
					item.Status,
					item.Version,
					item.ExpiresAt,
					item.LastUsedAt,
					item.RevokedAt,
					item.CreatedAt,
					item.UpdatedAt,
					true,
					true,
				)
			})
		},
	}
	repository, err := NewPostgresAdminAPIKeyWriteRepository(queryer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := repository.CreateAPIKey(context.Background(), command)
	if err != nil || !checkedArguments ||
		result.Status != "CREATED" ||
		result.Replayed ||
		result.IssuanceID != command.IssuanceID ||
		result.APIKey.KeyID != command.KeyID {
		t.Fatalf("result=%#v checked=%t error=%v", result, checkedArguments, err)
	}
}

func TestPostgresAdminAPIKeyWriteRepositoryUsesCASRevokeWrapper(t *testing.T) {
	command := validRevokeAdminAPIKeyTestCommand()
	queryer := &adminWritePGQueryerStub{
		queryRow: func(
			_ context.Context,
			sql string,
			args ...any,
		) pgx.Row {
			normalized := strings.Join(strings.Fields(sql), " ")
			if !strings.Contains(
				normalized,
				"FROM merchant.revoke_admin_api_key(",
			) ||
				strings.Contains(normalized, "UPDATE ") ||
				len(args) != 14 ||
				args[8] != command.KeyID ||
				args[9] != command.ExpectedVersion {
				t.Fatalf("unsafe revoke wrapper: %s args=%#v", sql, args)
			}
			item := validAdminAPIKeyTestMetadata(
				command.KeyID,
				"REVOKED",
				command.ExpectedVersion+1,
			)
			return postgresRowFunc(func(dest ...any) error {
				return assignAdminAPIKeyScan(
					dest,
					"REVOKED",
					false,
					item.MerchantNo,
					item.StoreNo,
					item.KeyID,
					item.SecretFingerprint,
					item.Permissions,
					item.AllowedIPs,
					item.Status,
					item.Version,
					item.ExpiresAt,
					item.LastUsedAt,
					item.RevokedAt,
					item.CreatedAt,
					item.UpdatedAt,
					true,
					true,
				)
			})
		},
	}
	repository, err := NewPostgresAdminAPIKeyWriteRepository(queryer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := repository.RevokeAPIKey(context.Background(), command)
	if err != nil ||
		result.APIKey.Status != "REVOKED" ||
		result.APIKey.Version != command.ExpectedVersion+1 {
		t.Fatalf("result=%#v error=%v", result, err)
	}
}

func TestPostgresAdminAPIKeyWriteStatusMappingIsGranular(t *testing.T) {
	createCases := []struct {
		status string
		want   error
	}{
		{status: "PARENT_INACTIVE", want: ErrAdminAPIKeyParentInactive},
		{status: "IDEMPOTENCY_CONFLICT", want: ErrAdminWriteIdempotencyConflict},
		{status: "KEY_ID_CONFLICT", want: ErrAdminWriteConflict},
		{status: "KEY_MATERIAL_CONFLICT", want: ErrAdminAPIKeyMaterialConflict},
		{status: "UNKNOWN", want: ErrUnavailable},
	}
	for _, test := range createCases {
		if err := mapPostgresAdminAPIKeyCreateStatus(
			test.status,
			false,
		); !errors.Is(err, test.want) {
			t.Fatalf("create status %s error=%v want=%v", test.status, err, test.want)
		}
	}
	revokeCases := []struct {
		status string
		want   error
	}{
		{status: "VERSION_CONFLICT", want: ErrAdminWriteVersionConflict},
		{status: "INVALID_STATE", want: ErrAdminWriteInvalidStateTransition},
		{status: "IDEMPOTENCY_CONFLICT", want: ErrAdminWriteIdempotencyConflict},
		{status: "UNKNOWN", want: ErrUnavailable},
	}
	for _, test := range revokeCases {
		if err := mapPostgresAdminAPIKeyRevokeStatus(
			test.status,
			false,
		); !errors.Is(err, test.want) {
			t.Fatalf("revoke status %s error=%v want=%v", test.status, err, test.want)
		}
	}
}

func validAdminAPIKeyRepositoryTestCommand() CreateAdminAPIKeyRepositoryCommand {
	base := validCreateAdminAPIKeyTestCommand()
	base.AllowedIPs, _ = normalizeAdminAPIKeyAllowedIPs(base.AllowedIPs)
	issued := validAdminAPIKeyIssuedSecret()
	return CreateAdminAPIKeyRepositoryCommand{
		CreateAdminAPIKeyCommand: base,
		MerchantID:               adminAPIKeyTestMerchantID,
		StoreID:                  adminAPIKeyTestStoreID,
		APIKeyID:                 adminAPIKeyTestKeyUUID,
		IssuanceID:               adminAPIKeyTestIssuanceID,
		KeyID:                    adminAPIKeyTestKeyID,
		SecretCiphertext:         issued.Envelope.Ciphertext,
		SecretNonce:              issued.Envelope.Nonce,
		EnvelopeVersion:          issued.Envelope.EnvelopeVersion,
		SecretKeyVersion:         issued.Envelope.KeyVersion,
		SecretHash:               issued.SecretHash,
		SecretFingerprint:        issued.SecretFingerprint,
	}
}

func assignAdminAPIKeyScan(destinations []any, values ...any) error {
	if len(destinations) != len(values) {
		return fmt.Errorf(
			"scan arity=%d; want %d",
			len(destinations),
			len(values),
		)
	}
	for index, value := range values {
		switch target := destinations[index].(type) {
		case *string:
			typed, ok := value.(string)
			if !ok {
				return fmt.Errorf("scan %d is not string", index)
			}
			*target = typed
		case *bool:
			typed, ok := value.(bool)
			if !ok {
				return fmt.Errorf("scan %d is not bool", index)
			}
			*target = typed
		case *int64:
			typed, ok := value.(int64)
			if !ok {
				return fmt.Errorf("scan %d is not int64", index)
			}
			*target = typed
		case *time.Time:
			typed, ok := value.(time.Time)
			if !ok {
				return fmt.Errorf("scan %d is not time.Time", index)
			}
			*target = typed
		case **time.Time:
			if value == nil {
				*target = nil
				continue
			}
			typed, ok := value.(*time.Time)
			if !ok {
				return fmt.Errorf("scan %d is not *time.Time", index)
			}
			if typed == nil {
				*target = nil
				continue
			}
			cloned := *typed
			*target = &cloned
		case *[]string:
			typed, ok := value.([]string)
			if !ok {
				return fmt.Errorf("scan %d is not []string", index)
			}
			*target = append([]string(nil), typed...)
		default:
			return fmt.Errorf(
				"unsupported scan destination %s",
				reflect.TypeOf(destinations[index]),
			)
		}
	}
	return nil
}
