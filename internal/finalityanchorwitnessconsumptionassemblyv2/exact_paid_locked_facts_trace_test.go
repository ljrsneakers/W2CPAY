package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"errors"
	"testing"
)

func TestV28ExactPaidFreshLockedFactsTraceProducesExistingPlanV1(t *testing.T) {
	fields := exactPaidGenerationPlanFixtureV1(t)
	direct, err := buildV28ExactPaidGenerationPlanV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	traced, err := validateV28ExactPaidFreshLockedFactsTraceV1(exactPaidLockedFactsTraceFixtureV1(fields), fields)
	if err != nil {
		t.Fatal(err)
	}
	directRaw, err := direct.Receipt.CanonicalCopyV1()
	if err != nil {
		t.Fatal(err)
	}
	tracedRaw, err := traced.Receipt.CanonicalCopyV1()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(directRaw, tracedRaw) || direct.WriteOrder != traced.WriteOrder {
		t.Fatal("locked-facts trace changed the frozen grouped plan")
	}
}

func TestV28ExactPaidFreshLockedFactsTraceRejectsOrderScopeAndResidueDriftV1(t *testing.T) {
	fields := exactPaidGenerationPlanFixtureV1(t)
	valid := exactPaidLockedFactsTraceFixtureV1(fields)
	tests := []struct {
		name   string
		change func(*exactPaidLockedFactsTraceV1)
	}{
		{"missing step", func(value *exactPaidLockedFactsTraceV1) { value.Steps = value.Steps[:13] }},
		{"duplicate step", func(value *exactPaidLockedFactsTraceV1) { value.Steps[3] = value.Steps[2] }},
		{"swapped step", func(value *exactPaidLockedFactsTraceV1) {
			value.Steps[4], value.Steps[5] = value.Steps[5], value.Steps[4]
		}},
		{"wrong lock", func(value *exactPaidLockedFactsTraceV1) { value.Steps[2].Mode = exactPaidLockedModeUpdateV1 }},
		{"unsorted keys", func(value *exactPaidLockedFactsTraceV1) {
			value.Steps[0].ScopeKeys[0], value.Steps[0].ScopeKeys[1] = value.Steps[0].ScopeKeys[1], value.Steps[0].ScopeKeys[0]
		}},
		{"duplicate key", func(value *exactPaidLockedFactsTraceV1) { value.Steps[5].RowKeys[1] = value.Steps[5].RowKeys[0] }},
		{"missing singleton", func(value *exactPaidLockedFactsTraceV1) { value.Steps[4].RowKeys = nil }},
		{"extra singleton", func(value *exactPaidLockedFactsTraceV1) {
			value.Steps[4].ScopeKeys = append(value.Steps[4].ScopeKeys, "finality:extra")
			value.Steps[4].RowKeys = append(value.Steps[4].RowKeys, "finality:extra")
		}},
		{"missing referenced row", func(value *exactPaidLockedFactsTraceV1) { value.Steps[7].RowKeys = value.Steps[7].RowKeys[:1] }},
		{"extra referenced row", func(value *exactPaidLockedFactsTraceV1) {
			value.Steps[8].RowKeys = append(value.Steps[8].RowKeys, "request:extra")
		}},
		{"candidate splice", func(value *exactPaidLockedFactsTraceV1) { value.Steps[0].ScopeKeys[0] = "asset:spliced" }},
		{"allocation residue", func(value *exactPaidLockedFactsTraceV1) { value.Steps[12].RowKeys = []string{"allocation:unexpected"} }},
		{"effect residue", func(value *exactPaidLockedFactsTraceV1) { value.Steps[13].RowKeys = []string{"hold:unexpected"} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			trace := cloneExactPaidLockedFactsTraceV1(valid)
			test.change(&trace)
			if _, err := validateV28ExactPaidFreshLockedFactsTraceV1(trace, fields); !errors.Is(err, errExactPaidLockedFactsTraceV1) {
				t.Fatalf("error = %v; want locked-facts trace invariant", err)
			}
		})
	}
}

func TestV28ExactPaidFreshLockedFactsTraceStillRejectsGenerationSpliceV1(t *testing.T) {
	fields := exactPaidGenerationPlanFixtureV1(t)
	trace := exactPaidLockedFactsTraceFixtureV1(fields)
	fields.History.AmountAtomic = "2000000"
	if _, err := validateV28ExactPaidFreshLockedFactsTraceV1(trace, fields); !errors.Is(err, errExactPaidLockedFactsTraceV1) {
		t.Fatalf("error = %v; want locked-facts trace invariant", err)
	}
}

func exactPaidLockedFactsTraceFixtureV1(fields exactPaidGenerationPlanFieldsV1) exactPaidLockedFactsTraceV1 {
	expected := expectedExactPaidLockedFactKeysV1(fields)
	steps := make([]exactPaidLockedFactTraceStepV1, len(exactPaidLockedFactOrderV1))
	for index, specification := range exactPaidLockedFactOrderV1 {
		steps[index] = exactPaidLockedFactTraceStepV1{
			Step: specification.step, Mode: specification.mode,
			ScopeKeys: append([]string(nil), expected[index]...),
			RowKeys:   append([]string(nil), expected[index]...),
		}
	}
	steps[5].ScopeKeys = sortedExactPaidLockedKeysV1("endpoint:endpoint-a", "group:group-a", "provider:provider-a")
	steps[5].RowKeys = append([]string(nil), steps[5].ScopeKeys...)
	steps[6].ScopeKeys = nil
	steps[6].RowKeys = nil
	steps[7].ScopeKeys = sortedExactPaidLockedKeysV1("manifest:manifest-a", "observation:slot-a")
	steps[7].RowKeys = append([]string(nil), steps[7].ScopeKeys...)
	steps[8].ScopeKeys = sortedExactPaidLockedKeysV1("activation:activation-a", "request:request-a")
	steps[8].RowKeys = append([]string(nil), steps[8].ScopeKeys...)
	steps[12].RowKeys = nil
	steps[13].RowKeys = nil
	return exactPaidLockedFactsTraceV1{Steps: steps}
}

func cloneExactPaidLockedFactsTraceV1(value exactPaidLockedFactsTraceV1) exactPaidLockedFactsTraceV1 {
	result := exactPaidLockedFactsTraceV1{Steps: make([]exactPaidLockedFactTraceStepV1, len(value.Steps))}
	for index, step := range value.Steps {
		result.Steps[index] = exactPaidLockedFactTraceStepV1{
			Step: step.Step, Mode: step.Mode,
			ScopeKeys: append([]string(nil), step.ScopeKeys...),
			RowKeys:   append([]string(nil), step.RowKeys...),
		}
	}
	return result
}
