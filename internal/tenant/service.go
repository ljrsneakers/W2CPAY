package tenant

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

var (
	ErrInvalidServiceConfig = errors.New("invalid tenant reader service configuration")
	ErrInvalidRequest       = errors.New("invalid tenant reader request")
	ErrForbidden            = errors.New("tenant resource forbidden")
	ErrNotFound             = errors.New("tenant resource not found")
	ErrUnavailable          = errors.New("tenant reader unavailable")
)

const (
	permissionMerchantRead = "merchant.read"
	permissionStoreRead    = "store.read"
	permissionAPIKeyRead   = "api_key.read"
)

// Repository applies AuthorizationScope inside every PostgreSQL statement.
// Implementations must never load an unscoped resource for later filtering.
type Repository interface {
	ListMerchants(
		ctx context.Context,
		scope AuthorizationScope,
		after string,
		fetchLimit int,
	) ([]Merchant, error)
	GetMerchant(
		ctx context.Context,
		scope AuthorizationScope,
		merchantNo string,
	) (Merchant, error)
	ListStores(
		ctx context.Context,
		scope AuthorizationScope,
		merchantNo string,
		after string,
		fetchLimit int,
	) ([]Store, error)
	GetStore(
		ctx context.Context,
		scope AuthorizationScope,
		merchantNo string,
		storeNo string,
	) (Store, error)
	ListAPIKeys(
		ctx context.Context,
		scope AuthorizationScope,
		merchantNo string,
		storeNo string,
		after string,
		fetchLimit int,
	) ([]APIKeyMetadata, error)
	GetAPIKey(
		ctx context.Context,
		scope AuthorizationScope,
		merchantNo string,
		storeNo string,
		keyID string,
	) (APIKeyMetadata, error)
}

// Service extracts one exact live permission scope from Authorization and
// delegates only pre-authorized reads to Repository. Callers own context
// deadlines; the service never creates or extends one.
type Service struct {
	repository Repository
}

func NewService(repository Repository) (*Service, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidServiceConfig
	}
	return &Service{repository: repository}, nil
}

func (service *Service) ListMerchants(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[Merchant], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[Merchant]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[Merchant]{}, err
	}
	limit, err := normalizeListOptions(options, validateMerchantNo)
	if err != nil {
		return Page[Merchant]{}, err
	}
	scope, err := permissionScope(authorization, permissionMerchantRead)
	if err != nil {
		return Page[Merchant]{}, err
	}
	items, err := service.repository.ListMerchants(
		ctx,
		scope,
		options.After,
		limit+1,
	)
	if err != nil {
		return Page[Merchant]{}, normalizeRepositoryError(ctx, err)
	}
	for _, item := range items {
		if !validMerchant(item) {
			return Page[Merchant]{}, ErrUnavailable
		}
	}
	return merchantPage(items, limit), nil
}

func (service *Service) GetMerchant(
	ctx context.Context,
	authorization *auth.Authorization,
	merchantNo string,
) (Merchant, error) {
	if service == nil || isNilDependency(service.repository) {
		return Merchant{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Merchant{}, err
	}
	if !validateMerchantNo(merchantNo) {
		return Merchant{}, ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionMerchantRead)
	if err != nil {
		return Merchant{}, err
	}
	item, err := service.repository.GetMerchant(ctx, scope, merchantNo)
	if err != nil {
		return Merchant{}, normalizeRepositoryError(ctx, err)
	}
	if !validMerchant(item) {
		return Merchant{}, ErrUnavailable
	}
	return item, nil
}

func (service *Service) ListStores(
	ctx context.Context,
	authorization *auth.Authorization,
	merchantNo string,
	options ListOptions,
) (Page[Store], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[Store]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[Store]{}, err
	}
	if !validateMerchantNo(merchantNo) {
		return Page[Store]{}, ErrInvalidRequest
	}
	limit, err := normalizeListOptions(options, validateStoreNo)
	if err != nil {
		return Page[Store]{}, err
	}
	scope, err := permissionScope(authorization, permissionStoreRead)
	if err != nil {
		return Page[Store]{}, err
	}
	items, err := service.repository.ListStores(
		ctx,
		scope,
		merchantNo,
		options.After,
		limit+1,
	)
	if err != nil {
		return Page[Store]{}, normalizeRepositoryError(ctx, err)
	}
	for _, item := range items {
		if !validStore(item) {
			return Page[Store]{}, ErrUnavailable
		}
	}
	return storePage(items, limit), nil
}

func (service *Service) GetStore(
	ctx context.Context,
	authorization *auth.Authorization,
	merchantNo string,
	storeNo string,
) (Store, error) {
	if service == nil || isNilDependency(service.repository) {
		return Store{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Store{}, err
	}
	if !validateMerchantNo(merchantNo) || !validateStoreNo(storeNo) {
		return Store{}, ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionStoreRead)
	if err != nil {
		return Store{}, err
	}
	item, err := service.repository.GetStore(
		ctx,
		scope,
		merchantNo,
		storeNo,
	)
	if err != nil {
		return Store{}, normalizeRepositoryError(ctx, err)
	}
	if !validStore(item) {
		return Store{}, ErrUnavailable
	}
	return cloneStore(item), nil
}

func (service *Service) ListAPIKeys(
	ctx context.Context,
	authorization *auth.Authorization,
	merchantNo string,
	storeNo string,
	options ListOptions,
) (Page[APIKeyMetadata], error) {
	if service == nil || isNilDependency(service.repository) {
		return Page[APIKeyMetadata]{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return Page[APIKeyMetadata]{}, err
	}
	if !validateMerchantNo(merchantNo) || !validateStoreNo(storeNo) {
		return Page[APIKeyMetadata]{}, ErrInvalidRequest
	}
	limit, err := normalizeListOptions(options, validateKeyID)
	if err != nil {
		return Page[APIKeyMetadata]{}, err
	}
	scope, err := permissionScope(authorization, permissionAPIKeyRead)
	if err != nil {
		return Page[APIKeyMetadata]{}, err
	}
	items, err := service.repository.ListAPIKeys(
		ctx,
		scope,
		merchantNo,
		storeNo,
		options.After,
		limit+1,
	)
	if err != nil {
		return Page[APIKeyMetadata]{}, normalizeRepositoryError(ctx, err)
	}
	for _, item := range items {
		if !validAPIKeyMetadata(item) {
			return Page[APIKeyMetadata]{}, ErrUnavailable
		}
	}
	return apiKeyPage(items, limit), nil
}

func (service *Service) GetAPIKey(
	ctx context.Context,
	authorization *auth.Authorization,
	merchantNo string,
	storeNo string,
	keyID string,
) (APIKeyMetadata, error) {
	if service == nil || isNilDependency(service.repository) {
		return APIKeyMetadata{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return APIKeyMetadata{}, err
	}
	if !validateMerchantNo(merchantNo) ||
		!validateStoreNo(storeNo) ||
		!validateKeyID(keyID) {
		return APIKeyMetadata{}, ErrInvalidRequest
	}
	scope, err := permissionScope(authorization, permissionAPIKeyRead)
	if err != nil {
		return APIKeyMetadata{}, err
	}
	item, err := service.repository.GetAPIKey(
		ctx,
		scope,
		merchantNo,
		storeNo,
		keyID,
	)
	if err != nil {
		return APIKeyMetadata{}, normalizeRepositoryError(ctx, err)
	}
	if !validAPIKeyMetadata(item) {
		return APIKeyMetadata{}, ErrUnavailable
	}
	return cloneAPIKey(item), nil
}

func permissionScope(
	authorization *auth.Authorization,
	permission string,
) (AuthorizationScope, error) {
	if authorization == nil {
		return AuthorizationScope{}, ErrForbidden
	}
	grants := authorization.EffectivePermissions()
	merchantIDs := make([]string, 0, len(grants))
	seen := make(map[string]struct{}, len(grants))
	platformAllowed := false
	for _, grant := range grants {
		if grant.Permission != permission {
			continue
		}
		switch grant.Scope {
		case auth.PermissionGrantScopePlatform:
			platformAllowed = true
		case auth.PermissionGrantScopeMerchant:
			if _, exists := seen[grant.MerchantID]; exists {
				continue
			}
			seen[grant.MerchantID] = struct{}{}
			merchantIDs = append(merchantIDs, grant.MerchantID)
		}
	}
	if !platformAllowed && len(merchantIDs) == 0 {
		return AuthorizationScope{}, ErrForbidden
	}
	sort.Strings(merchantIDs)
	return AuthorizationScope{
		PlatformAllowed: platformAllowed,
		MerchantIDs:     merchantIDs,
		trusted:         true,
	}, nil
}

func normalizeListOptions(
	options ListOptions,
	cursorValidator func(string) bool,
) (int, error) {
	if options.Limit < 0 || options.Limit > MaxListLimit {
		return 0, ErrInvalidRequest
	}
	if options.After != "" && !cursorValidator(options.After) {
		return 0, ErrInvalidRequest
	}
	if options.Limit == 0 {
		return DefaultListLimit, nil
	}
	return options.Limit, nil
}

func merchantPage(items []Merchant, limit int) Page[Merchant] {
	if len(items) == 0 {
		return Page[Merchant]{Items: []Merchant{}}
	}
	page := Page[Merchant]{Items: append([]Merchant(nil), items...)}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		page.NextCursor = page.Items[len(page.Items)-1].MerchantNo
	}
	return page
}

func storePage(items []Store, limit int) Page[Store] {
	page := Page[Store]{Items: make([]Store, 0, min(len(items), limit))}
	for index, item := range items {
		if index == limit {
			break
		}
		page.Items = append(page.Items, cloneStore(item))
	}
	if len(items) > limit && len(page.Items) > 0 {
		page.NextCursor = page.Items[len(page.Items)-1].StoreNo
	}
	return page
}

func apiKeyPage(items []APIKeyMetadata, limit int) Page[APIKeyMetadata] {
	page := Page[APIKeyMetadata]{
		Items: make([]APIKeyMetadata, 0, min(len(items), limit)),
	}
	for index, item := range items {
		if index == limit {
			break
		}
		page.Items = append(page.Items, cloneAPIKey(item))
	}
	if len(items) > limit && len(page.Items) > 0 {
		page.NextCursor = page.Items[len(page.Items)-1].KeyID
	}
	return page
}

func cloneStore(item Store) Store {
	return item
}

func cloneAPIKey(item APIKeyMetadata) APIKeyMetadata {
	item.Permissions = append([]string(nil), item.Permissions...)
	item.AllowedIPs = append([]string(nil), item.AllowedIPs...)
	sort.Strings(item.Permissions)
	sort.Strings(item.AllowedIPs)
	return item
}

func normalizeRepositoryError(ctx context.Context, err error) error {
	if contextErr := ctx.Err(); contextErr != nil {
		return contextErr
	}
	switch {
	case errors.Is(err, context.Canceled),
		errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, ErrNotFound):
		return ErrNotFound
	case errors.Is(err, ErrForbidden):
		return ErrForbidden
	case errors.Is(err, ErrInvalidRequest):
		return ErrInvalidRequest
	default:
		return fmt.Errorf("%w: repository read failed", ErrUnavailable)
	}
}

func validateContext(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidRequest
	}
	return ctx.Err()
}

func isNilDependency(value any) bool {
	if value == nil {
		return true
	}
	reflection := reflect.ValueOf(value)
	switch reflection.Kind() {
	case reflect.Chan,
		reflect.Func,
		reflect.Interface,
		reflect.Map,
		reflect.Pointer,
		reflect.Slice:
		return reflection.IsNil()
	default:
		return false
	}
}
