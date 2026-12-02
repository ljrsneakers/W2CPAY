package auth

import "reflect"

// isNilAuthValue detects typed-nil interface values before invoking caller
// implementations. It is used only at construction and input boundaries.
func isNilAuthValue(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
