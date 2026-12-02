// Command schema54-money-compatibility-candidate creates deterministic evidence
// for the current Schema54 incompatibility. A valid invocation exits 3 and can
// never produce a compatibility approval or readiness success.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/w2cpay/w2c-crypto-pay/internal/fundingcompatgate"
)

const (
	maxQueryDocumentBytesV1    = 2 << 20
	maxSourceFileBytesV1       = 4 << 20
	maxMigrationManifestV1     = 256 << 10
	maxBuildManifestV1         = 4 << 20
	maxRuntimeSourceManifestV1 = 256 << 10
	maxJSONDepthV1             = 64
	exitRejectedV1             = 1
	exitUsageV1                = 2
	exitBlockedV1              = 3
)

type digestDocumentV1 struct {
	M28Finality       string `json:"M28_FINALITY_V1.catalog_sha256"`
	M28Matcher        string `json:"M28_MATCHER_V1.catalog_sha256"`
	M29Reconciler     string `json:"M29_RECONCILER_V1.catalog_sha256"`
	M34Fulfillment    string `json:"M34_FULFILLMENT_V1.catalog_sha256"`
	M38Promoter       string `json:"M38_PROMOTER_V3.catalog_sha256"`
	M44Activation     string `json:"M44_ACTIVATION_PROVENANCE_V1.catalog_sha256"`
	M45Containment    string `json:"M45_CONTAINMENT_V1.catalog_sha256"`
	M52Stub           string `json:"M52_STUB.catalog_sha256"`
	M53Classifier     string `json:"M53_CLASSIFIER_V2.catalog_sha256"`
	M54Topology       string `json:"M54_TOPOLOGY.catalog_sha256"`
	MoneyPathACL      string `json:"MONEY_PATH.acl_sha256"`
	MoneyPathBehavior string `json:"MONEY_PATH.behavior_sha256"`
}

func (d digestDocumentV1) Map() map[string]string {
	return map[string]string{
		"M28_FINALITY_V1.catalog_sha256":              d.M28Finality,
		"M28_MATCHER_V1.catalog_sha256":               d.M28Matcher,
		"M29_RECONCILER_V1.catalog_sha256":            d.M29Reconciler,
		"M34_FULFILLMENT_V1.catalog_sha256":           d.M34Fulfillment,
		"M38_PROMOTER_V3.catalog_sha256":              d.M38Promoter,
		"M44_ACTIVATION_PROVENANCE_V1.catalog_sha256": d.M44Activation,
		"M45_CONTAINMENT_V1.catalog_sha256":           d.M45Containment,
		"M52_STUB.catalog_sha256":                     d.M52Stub,
		"M53_CLASSIFIER_V2.catalog_sha256":            d.M53Classifier,
		"M54_TOPOLOGY.catalog_sha256":                 d.M54Topology,
		"MONEY_PATH.acl_sha256":                       d.MoneyPathACL,
		"MONEY_PATH.behavior_sha256":                  d.MoneyPathBehavior,
	}
}

type queryDocumentV1 struct {
	ABI              string                           `json:"abi"`
	ServerVersionNum uint64                           `json:"server_version_num"`
	SchemaVersion    uint64                           `json:"schema_version"`
	SchemaDirty      *bool                            `json:"schema_dirty"`
	Versions         fundingcompatgate.VersionsV1     `json:"versions"`
	Capabilities     fundingcompatgate.CapabilitiesV1 `json:"capabilities"`
	Scenarios        fundingcompatgate.ScenariosV1    `json:"scenarios"`
	Members          []string                         `json:"members"`
	Digests          digestDocumentV1                 `json:"digests"`
}

type optionsV1 struct {
	compatibilitySQL, sql086, runner                         string
	migrationsManifest, buildManifest, runtimeSourceManifest string
	postgresOCIIndex, postgresPlatform, postgresOS           string
	postgresArchitecture, postgresVariant                    string
	builderOCIIndex, builderPlatform, builderOS              string
	builderArchitecture, builderVariant                      string
	toolsImageID, goToolchainVersion                         string
}

var (
	migrationLineV1              = regexp.MustCompile(`^(0000[0-4][0-9]|00005[0-4])_[A-Za-z0-9_]+\.up\.sql\t[a-f0-9]{64}$`)
	manifestLineV1               = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*\t[a-f0-9]{64}$`)
	requiredRuntimeSourcePathsV1 = []string{
		"cmd/discovery-promoter/main.go",
		"cmd/matcher/main.go",
		"cmd/reconciler/main.go",
		"deploy/discovery/start-discovery-role.sh",
		"deploy/discovery/start-production-discovery.sh",
		"deploy/discovery/verify-payment-matcher-compatibility.sh",
		"deploy/scripts/production-release-gate.sh",
		"docker-compose.yml",
		"internal/discoverypromoter/promoter.go",
		"internal/m55startupgate/gate.go",
		"internal/m55startupgate/types.go",
		"internal/paymentmatcherpg/postgres.go",
		"internal/paymentmodel/model.go",
		"internal/paymentreconcilerjournalpg/postgres.go",
		"internal/paymentreconcilerpg/postgres.go",
		"internal/paymentreconcilerv2pg/postgres.go",
		"internal/platform/process/discovery_promoter.go",
		"internal/platform/process/matcher.go",
		"internal/platform/process/reconciler.go",
		"internal/v3funding/digest.go",
		"internal/v3funding/validator.go",
	}
)

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func realMain(args []string, in io.Reader, out, errOut io.Writer) int {
	flags := flag.NewFlagSet("schema54-money-compatibility-candidate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var options optionsV1
	flags.StringVar(&options.compatibilitySQL, "compatibility-sql", "", "read-only compatibility SQL path")
	flags.StringVar(&options.sql086, "sql086", "", "read-only SQL086 path")
	flags.StringVar(&options.runner, "runner", "", "read-only runner path")
	flags.StringVar(&options.migrationsManifest, "migrations-manifest", "", "001..054 migration manifest path")
	flags.StringVar(&options.buildManifest, "build-manifest", "", "build source manifest path")
	flags.StringVar(&options.runtimeSourceManifest, "runtime-source-manifest", "", "runtime source manifest path")
	flags.StringVar(&options.postgresOCIIndex, "postgres-oci-index-digest", "", "PostgreSQL OCI index digest")
	flags.StringVar(&options.postgresPlatform, "postgres-platform-manifest-digest", "", "PostgreSQL platform manifest digest")
	flags.StringVar(&options.postgresOS, "postgres-os", "", "PostgreSQL image OS")
	flags.StringVar(&options.postgresArchitecture, "postgres-architecture", "", "PostgreSQL image architecture")
	flags.StringVar(&options.postgresVariant, "postgres-variant", "", "PostgreSQL image variant")
	flags.StringVar(&options.builderOCIIndex, "builder-oci-index-digest", "", "Go builder OCI index digest")
	flags.StringVar(&options.builderPlatform, "builder-platform-manifest-digest", "", "Go builder platform manifest digest")
	flags.StringVar(&options.builderOS, "builder-os", "", "Go builder image OS")
	flags.StringVar(&options.builderArchitecture, "builder-architecture", "", "Go builder image architecture")
	flags.StringVar(&options.builderVariant, "builder-variant", "", "Go builder image variant")
	flags.StringVar(&options.toolsImageID, "tools-image-id", "", "built tools image ID")
	flags.StringVar(&options.goToolchainVersion, "go-toolchain-version", "", "Go toolchain version")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !options.complete() {
		_, _ = fmt.Fprintln(errOut, "schema54 money compatibility candidate usage rejected")
		return exitUsageV1
	}
	report, err := generateCandidateV1(in, options)
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "schema54 money compatibility candidate rejected")
		return exitRejectedV1
	}
	written, err := out.Write(report)
	if err != nil || written != len(report) {
		_, _ = fmt.Fprintln(errOut, "schema54 money compatibility candidate rejected")
		return exitRejectedV1
	}
	return exitBlockedV1
}

func (o optionsV1) complete() bool {
	required := []string{
		o.compatibilitySQL, o.sql086, o.runner, o.migrationsManifest, o.buildManifest,
		o.runtimeSourceManifest, o.postgresOCIIndex, o.postgresPlatform, o.postgresOS,
		o.postgresArchitecture, o.builderOCIIndex, o.builderPlatform, o.builderOS,
		o.builderArchitecture, o.toolsImageID, o.goToolchainVersion,
	}
	for _, value := range required {
		if value == "" {
			return false
		}
	}
	return true
}

func generateCandidateV1(in io.Reader, options optionsV1) ([]byte, error) {
	document, err := readQueryDocumentV1(in)
	if err != nil {
		return nil, err
	}
	compatibilitySQLSHA, err := hashCanonicalSourceFileV1(options.compatibilitySQL, maxSourceFileBytesV1)
	if err != nil {
		return nil, err
	}
	sql086SHA, err := hashCanonicalSourceFileV1(options.sql086, maxSourceFileBytesV1)
	if err != nil {
		return nil, err
	}
	runnerSHA, err := hashCanonicalSourceFileV1(options.runner, maxSourceFileBytesV1)
	if err != nil {
		return nil, err
	}
	migrationsSHA, migrationFiles, err := manifestCollectionSHAV1(options.migrationsManifest, maxMigrationManifestV1, true, nil)
	if err != nil {
		return nil, err
	}
	buildSHA, buildFiles, err := manifestCollectionSHAV1(options.buildManifest, maxBuildManifestV1, false, nil)
	if err != nil {
		return nil, err
	}
	runtimeSHA, runtimeFiles, err := manifestCollectionSHAV1(options.runtimeSourceManifest, maxRuntimeSourceManifestV1, false, requiredRuntimeSourcePathsV1)
	if err != nil {
		return nil, err
	}
	if document.SchemaDirty == nil {
		return nil, errors.New("schema_dirty is null or missing")
	}
	facts := fundingcompatgate.FactsV1{
		Versions: document.Versions, Capabilities: document.Capabilities,
		Scenarios: document.Scenarios, Members: document.Members,
	}
	candidate := fundingcompatgate.CandidateEvidenceV1{
		CompatibilitySQLSHA256: compatibilitySQLSHA,
		SQL086SHA256:           sql086SHA,
		MigrationsSHA256:       migrationsSHA,
		RunnerSHA256:           runnerSHA,
		BuildManifestSHA256:    buildSHA,
		RuntimeManifestSHA256:  runtimeSHA,
		MigrationFiles:         uint64(migrationFiles),
		BuildFiles:             uint64(buildFiles),
		RuntimeFiles:           uint64(runtimeFiles),
		ServerVersionNum:       document.ServerVersionNum,
		SchemaVersion:          document.SchemaVersion,
		SchemaDirty:            *document.SchemaDirty,
		PostgresImage: fundingcompatgate.ImageIdentityV1{
			OCIIndexDigest: options.postgresOCIIndex, PlatformManifestDigest: options.postgresPlatform,
			OS: options.postgresOS, Architecture: options.postgresArchitecture, Variant: options.postgresVariant,
		},
		BuilderImage: fundingcompatgate.ImageIdentityV1{
			OCIIndexDigest: options.builderOCIIndex, PlatformManifestDigest: options.builderPlatform,
			OS: options.builderOS, Architecture: options.builderArchitecture, Variant: options.builderVariant,
		},
		ToolsImageID:       options.toolsImageID,
		GoToolchainVersion: options.goToolchainVersion,
		Facts:              facts,
		Digests:            document.Digests.Map(),
	}
	if document.ABI != fundingcompatgate.EvidenceABIV1 {
		return nil, errors.New("ABI changed")
	}
	memberSHA, err := fundingcompatgate.MemberIdentitySHA256V1(document.Members)
	if err != nil {
		return nil, err
	}
	factsSHA, err := fundingcompatgate.FactsSHA256V1(facts)
	if err != nil {
		return nil, err
	}
	evidenceSHA, err := fundingcompatgate.CandidateEvidenceSHA256V1(candidate)
	if err != nil {
		return nil, err
	}
	var report bytes.Buffer
	lines := []string{
		"status=BLOCKED_CANDIDATE_NOT_APPROVED",
		"decision=" + fundingcompatgate.DecisionBlockV1,
		"code=" + fundingcompatgate.BlockCodeV1,
		"abi=" + fundingcompatgate.EvidenceABIV1,
		"member_sha256=" + memberSHA,
		"facts_sha256=" + factsSHA,
		"compatibility_sql_sha256=" + compatibilitySQLSHA,
		"sql086_sha256=" + sql086SHA,
		"migrations_sha256=" + migrationsSHA,
		fmt.Sprintf("migration_files=%d", migrationFiles),
		"runner_sha256=" + runnerSHA,
		"build_manifest_sha256=" + buildSHA,
		fmt.Sprintf("build_files=%d", buildFiles),
		"runtime_source_manifest_sha256=" + runtimeSHA,
		fmt.Sprintf("runtime_source_files=%d", runtimeFiles),
		"evidence_sha256=" + evidenceSHA,
		"external_trust=UNAVAILABLE",
	}
	for _, line := range lines {
		report.WriteString(line)
		report.WriteByte('\n')
	}
	return report.Bytes(), nil
}

func readQueryDocumentV1(in io.Reader) (queryDocumentV1, error) {
	var document queryDocumentV1
	raw, err := io.ReadAll(io.LimitReader(in, maxQueryDocumentBytesV1+1))
	if err != nil {
		return document, err
	}
	if len(raw) == 0 || len(raw) > maxQueryDocumentBytesV1 || !utf8.Valid(raw) ||
		bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) || bytes.Contains(raw, []byte{'\r'}) ||
		bytes.Contains(raw, []byte{0}) {
		return document, errors.New("query document is not canonical UTF-8")
	}
	if err := rejectDuplicateJSONKeysV1(raw); err != nil {
		return document, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return document, err
	}
	if err := requireJSONEOFV1(decoder); err != nil {
		return document, err
	}
	canonical, err := json.Marshal(document)
	if err != nil {
		return document, err
	}
	canonical = append(canonical, '\n')
	if !bytes.Equal(raw, canonical) {
		return document, errors.New("query document is not canonical JSON")
	}
	return document, nil
}

func rejectDuplicateJSONKeysV1(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := scanJSONValueV1(decoder, 0); err != nil {
		return err
	}
	return requireJSONEOFV1(decoder)
}

func scanJSONValueV1(decoder *json.Decoder, depth int) error {
	if depth > maxJSONDepthV1 {
		return errors.New("JSON nesting exceeds limit")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if _, exists := seen[key]; exists {
				return errors.New("duplicate JSON object key")
			}
			seen[key] = struct{}{}
			if err := scanJSONValueV1(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("unterminated JSON object")
		}
	case '[':
		for decoder.More() {
			if err := scanJSONValueV1(decoder, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("unterminated JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

func requireJSONEOFV1(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON documents")
		}
		return err
	}
	return nil
}

func hashCanonicalSourceFileV1(path string, maximum int64) (string, error) {
	raw, err := readRegularFileV1(path, maximum)
	if err != nil {
		return "", err
	}
	if !canonicalTextV1(raw) {
		return "", errors.New("source file is not canonical text")
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func manifestCollectionSHAV1(path string, maximum int64, migrations bool, requiredPaths []string) (string, int, error) {
	raw, err := readRegularFileV1(path, maximum)
	if err != nil {
		return "", 0, err
	}
	if !canonicalTextV1(raw) {
		return "", 0, errors.New("manifest is not canonical text")
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	if len(lines) == 0 || !sort.StringsAreSorted(lines) {
		return "", 0, errors.New("manifest is not sorted")
	}
	for index, line := range lines {
		if index > 0 && lines[index-1] >= line {
			return "", 0, errors.New("manifest entries are not unique")
		}
		pattern := manifestLineV1
		if migrations {
			pattern = migrationLineV1
		}
		if !pattern.MatchString(line) {
			return "", 0, errors.New("manifest line is invalid")
		}
		name := strings.SplitN(line, "\t", 2)[0]
		if strings.Contains(name, "//") || strings.Contains(name, "/./") ||
			strings.Contains(name, "../") || strings.HasSuffix(name, "/.") || strings.HasSuffix(name, "/..") {
			return "", 0, errors.New("manifest path is not canonical")
		}
		if migrations && !strings.HasPrefix(name, fmt.Sprintf("%06d_", index+1)) {
			return "", 0, errors.New("migration manifest is not exact 001..054 order")
		}
	}
	if migrations && len(lines) != 54 {
		return "", 0, errors.New("migration manifest does not contain 54 files")
	}
	if requiredPaths != nil {
		if len(lines) != len(requiredPaths) {
			return "", 0, errors.New("runtime source manifest cardinality changed")
		}
		for index, line := range lines {
			if strings.SplitN(line, "\t", 2)[0] != requiredPaths[index] {
				return "", 0, errors.New("runtime source manifest membership changed")
			}
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:]), len(lines), nil
}

func readRegularFileV1(path string, maximum int64) ([]byte, error) {
	if path == "" || len(path) > 4096 || strings.ContainsRune(path, 0) {
		return nil, errors.New("invalid evidence path")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("evidence path is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("open evidence file failed")
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, errors.New("evidence file identity changed")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		return nil, errors.New("evidence file exceeds size limit")
	}
	return raw, nil
}

func canonicalTextV1(raw []byte) bool {
	return len(raw) > 0 && raw[len(raw)-1] == '\n' && utf8.Valid(raw) &&
		!bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) && !bytes.Contains(raw, []byte{'\r'}) &&
		!bytes.Contains(raw, []byte{0})
}
