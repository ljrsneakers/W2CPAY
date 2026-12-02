// Package finalityanchorartifact persists immutable, content-addressed anchor artifacts.
package finalityanchorartifact

import "errors"

const maximumArtifact = 256 << 10

type FailureClass string

const (
	FailurePath     FailureClass = "ANCHOR_ARTIFACT_PATH_INVALID"
	FailureDigest   FailureClass = "ANCHOR_ARTIFACT_DIGEST_INVALID"
	FailureConflict FailureClass = "ANCHOR_ARTIFACT_CONFLICT"
	FailureIO       FailureClass = "ANCHOR_ARTIFACT_IO_UNAVAILABLE"
	FailureSize     FailureClass = "ANCHOR_ARTIFACT_SIZE_INVALID"
)

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string    { return "finality anchor artifact failed: " + string(e.Class) }
func fail(class FailureClass) error { return &Failure{Class: class} }

func ClassOf(err error) FailureClass {
	var value *Failure
	if errors.As(err, &value) && value != nil {
		return value.Class
	}
	return FailureIO
}

func (c FailureClass) ExitCode() int {
	switch c {
	case FailurePath:
		return 169
	case FailureDigest:
		return 170
	case FailureConflict:
		return 171
	case FailureSize:
		return 172
	default:
		return 173
	}
}
