package finalityanchorwitnesscoordinatorpgv1

import "testing"

func TestRuntimeCapabilityProfilesPinExactSchemaAndSixteenFunctionsV1(t *testing.T) {
	profiles := runtimeCapabilityProfilesV1()
	if len(profiles) != 3 {
		t.Fatalf("runtime capability profiles = %d", len(profiles))
	}
	wantCounts := []int{10, 4, 2}
	seenRoles := make(map[string]bool, len(profiles))
	seenSchemas := make(map[string]bool, len(profiles))
	seenFunctions := make(map[string]bool, 16)
	for index, profile := range profiles {
		if profile.role == "" || profile.schema == "" || profile.healthQuery == "" ||
			seenRoles[profile.role] || seenSchemas[profile.schema] ||
			len(profile.functions) != wantCounts[index] {
			t.Fatalf("runtime capability profile %d drifted: %+v", index, profile)
		}
		seenRoles[profile.role] = true
		seenSchemas[profile.schema] = true
		for _, function := range profile.functions {
			if function == "" || seenFunctions[function] {
				t.Fatalf("runtime function identity drifted: %q", function)
			}
			seenFunctions[function] = true
		}
		resolved, ok := runtimeCapabilityProfileForRoleV1(profile.role)
		if !ok || resolved.role != profile.role || resolved.schema != profile.schema ||
			len(resolved.functions) != len(profile.functions) {
			t.Fatalf("runtime profile lookup drifted for %s", profile.role)
		}
	}
	if len(seenFunctions) != 16 {
		t.Fatalf("runtime function inventory = %d", len(seenFunctions))
	}
	if _, ok := runtimeCapabilityProfileForRoleV1("candidate_runtime_a"); ok {
		t.Fatal("candidate runtime identity received a capability profile")
	}
}
