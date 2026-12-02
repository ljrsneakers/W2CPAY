// Command schema54-evidence-candidate converts catalog-query output into a
// deterministic candidate hash. It deliberately cannot create an approval.
package main

import (
	"bufio"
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

	"github.com/w2cpay/w2c-crypto-pay/internal/schema54approval"
)

const (
	maxQueryDocumentBytesV1     = 2 << 20
	maxMigrationManifestBytesV1 = 256 << 10
	maxJSONDepthV1              = 64
)

type countsV1 struct {
	Functions  int `json:"functions"`
	Relations  int `json:"relations"`
	Triggers   int `json:"triggers"`
	Extensions int `json:"extensions"`
	Overloads  int `json:"overloads"`
	Members    int `json:"members"`
}

type familiesV1 struct {
	Functions  []string `json:"functions"`
	Relations  []string `json:"relations"`
	Triggers   []string `json:"triggers"`
	Extensions []string `json:"extensions"`
	Overloads  []string `json:"overloads"`
}

type queryDocumentV1 struct {
	ABI              string     `json:"abi"`
	ServerVersionNum uint64     `json:"server_version_num"`
	SchemaVersion    uint64     `json:"schema_version"`
	SchemaDirty      *bool      `json:"schema_dirty"`
	Counts           countsV1   `json:"counts"`
	Missing          familiesV1 `json:"missing"`
	Extra            familiesV1 `json:"extra"`
	Members          []string   `json:"members"`
}

type optionsV1 struct {
	querySHA, sql086SHA, migrationsManifest                   string
	ociIndex, platformManifest, osName, architecture, variant string
	authClosureACL, m29m34Catalog                             string
	m29ACL, m29Catalog, m52ACL, m52Catalog                    string
}

var migrationLineV1 = regexp.MustCompile(`^(0000[0-4][0-9]|00005[0-4])_[A-Za-z0-9_]+\.up\.sql\t[a-f0-9]{64}$`)

func main() {
	opts := parseFlags()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "schema54 candidate rejected: positional arguments are forbidden")
		os.Exit(2)
	}
	if err := run(os.Stdin, os.Stdout, opts); err != nil {
		fmt.Fprintln(os.Stderr, "schema54 candidate rejected:", err)
		os.Exit(1)
	}
}

func parseFlags() optionsV1 {
	var o optionsV1
	flag.StringVar(&o.querySHA, "query-sha256", "", "catalog query SHA-256")
	flag.StringVar(&o.sql086SHA, "sql086-sha256", "", "SQL086 SHA-256")
	flag.StringVar(&o.migrationsManifest, "migrations-manifest", "", "001..054 name/tab/SHA-256 manifest")
	flag.StringVar(&o.ociIndex, "oci-index-digest", "", "PostgreSQL OCI index digest")
	flag.StringVar(&o.platformManifest, "platform-manifest-digest", "", "PostgreSQL platform manifest digest")
	flag.StringVar(&o.osName, "os", "", "PostgreSQL image OS")
	flag.StringVar(&o.architecture, "architecture", "", "PostgreSQL image architecture")
	flag.StringVar(&o.variant, "variant", "", "PostgreSQL image variant, if any")
	flag.StringVar(&o.authClosureACL, "digest-auth-closure-acl", "", "AUTH_CLOSURE_V1 ACL digest")
	flag.StringVar(&o.m29m34Catalog, "digest-m29-m34-explicit-catalog", "", "M29_M34_EXPLICIT_V1 catalog digest")
	flag.StringVar(&o.m29ACL, "digest-m29-acl", "", "M29_V1 ACL digest")
	flag.StringVar(&o.m29Catalog, "digest-m29-catalog", "", "M29_V1 catalog digest")
	flag.StringVar(&o.m52ACL, "digest-m52-stub-acl", "", "M52_STUB ACL digest")
	flag.StringVar(&o.m52Catalog, "digest-m52-stub-catalog", "", "M52_STUB catalog digest")
	flag.Parse()
	return o
}

func run(in io.Reader, out io.Writer, o optionsV1) error {
	raw, err := io.ReadAll(io.LimitReader(in, maxQueryDocumentBytesV1+1))
	if err != nil {
		return fmt.Errorf("read query document: %w", err)
	}
	if len(raw) > maxQueryDocumentBytesV1 {
		return errors.New("query document exceeds size limit")
	}
	if !utf8.Valid(raw) {
		return errors.New("query document is not valid UTF-8")
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return err
	}
	if err := requireExactJSONKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc queryDocumentV1
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("decode query document: %w", err)
	}
	if err := requireEOF(dec); err != nil {
		return err
	}
	if err := validateDocument(doc); err != nil {
		return err
	}
	migrationsSHA, migrationCount, err := migrationCollectionSHA(o.migrationsManifest)
	if err != nil {
		return err
	}
	digests := map[string]string{
		"AUTH_CLOSURE_V1.acl_sha256":         o.authClosureACL,
		"M29_M34_EXPLICIT_V1.catalog_sha256": o.m29m34Catalog,
		"M29_V1.acl_sha256":                  o.m29ACL,
		"M29_V1.catalog_sha256":              o.m29Catalog,
		"M52_STUB.acl_sha256":                o.m52ACL,
		"M52_STUB.catalog_sha256":            o.m52Catalog,
	}
	e := schema54approval.CandidateEvidenceV1{
		QuerySHA256:            o.querySHA,
		SQL086SHA256:           o.sql086SHA,
		MigrationsSHA256:       migrationsSHA,
		ServerVersionNum:       doc.ServerVersionNum,
		SchemaVersion:          doc.SchemaVersion,
		SchemaDirty:            *doc.SchemaDirty,
		OCIIndexDigest:         o.ociIndex,
		PlatformManifestDigest: o.platformManifest,
		OS:                     o.osName,
		Architecture:           o.architecture,
		Variant:                o.variant,
		Members:                doc.Members,
		Digests:                digests,
	}
	memberSHA, err := schema54approval.MemberIdentitySHA256V1(doc.Members)
	if err != nil {
		return fmt.Errorf("member identity: %w", err)
	}
	evidenceSHA, err := schema54approval.CandidateEvidenceSHA256V1(e)
	if err != nil {
		return fmt.Errorf("candidate evidence: %w", err)
	}
	fmt.Fprintln(out, "status=CANDIDATE_NOT_APPROVED")
	fmt.Fprintln(out, "abi="+schema54approval.EvidenceABIV1)
	fmt.Fprintln(out, "member_sha256="+memberSHA)
	fmt.Fprintln(out, "migrations_sha256="+migrationsSHA)
	fmt.Fprintf(out, "migration_files=%d\n", migrationCount)
	fmt.Fprintln(out, "evidence_sha256="+evidenceSHA)
	return nil
}

func requireExactJSONKeys(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return fmt.Errorf("decode JSON key map: %w", err)
	}
	if err := requireExactObjectKeys(top, "top", []string{
		"abi", "server_version_num", "schema_version", "schema_dirty",
		"counts", "missing", "extra", "members",
	}); err != nil {
		return err
	}
	var counts, missing, extra map[string]json.RawMessage
	if err := json.Unmarshal(top["counts"], &counts); err != nil {
		return errors.New("counts is not an object")
	}
	if err := json.Unmarshal(top["missing"], &missing); err != nil {
		return errors.New("missing is not an object")
	}
	if err := json.Unmarshal(top["extra"], &extra); err != nil {
		return errors.New("extra is not an object")
	}
	if err := requireExactObjectKeys(counts, "counts", []string{
		"functions", "relations", "triggers", "extensions", "overloads", "members",
	}); err != nil {
		return err
	}
	families := []string{"functions", "relations", "triggers", "extensions", "overloads"}
	if err := requireExactObjectKeys(missing, "missing", families); err != nil {
		return err
	}
	return requireExactObjectKeys(extra, "extra", families)
}

func requireExactObjectKeys(got map[string]json.RawMessage, name string, want []string) error {
	if got == nil || len(got) != len(want) {
		return fmt.Errorf("%s object key cardinality changed", name)
	}
	for _, key := range want {
		if _, ok := got[key]; !ok {
			return fmt.Errorf("%s object missing exact key %q", name, key)
		}
	}
	return nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := scanJSONValue(dec, 0); err != nil {
		return fmt.Errorf("JSON key preflight: %w", err)
	}
	return requireEOF(dec)
}

func scanJSONValue(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepthV1 {
		return errors.New("JSON nesting exceeds limit")
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate object key %q", key)
			}
			seen[key] = struct{}{}
			if err := scanJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("unterminated object")
		}
	case '[':
		for dec.More() {
			if err := scanJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("unterminated array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

func requireEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return fmt.Errorf("trailing JSON: %w", err)
	}
	return nil
}

func validateDocument(d queryDocumentV1) error {
	want := countsV1{Functions: 31, Relations: 23, Triggers: 17, Extensions: 1, Overloads: 3, Members: 75}
	if d.ABI != schema54approval.EvidenceABIV1 || d.ServerVersionNum != 160014 || d.SchemaVersion != 54 || d.SchemaDirty == nil || *d.SchemaDirty || d.Counts != want {
		return errors.New("query document has invalid fixed boundary")
	}
	for family, values := range map[string][]string{
		"missing.functions": d.Missing.Functions, "missing.relations": d.Missing.Relations,
		"missing.triggers": d.Missing.Triggers, "missing.extensions": d.Missing.Extensions,
		"missing.overloads": d.Missing.Overloads, "extra.functions": d.Extra.Functions,
		"extra.relations": d.Extra.Relations, "extra.triggers": d.Extra.Triggers,
		"extra.extensions": d.Extra.Extensions, "extra.overloads": d.Extra.Overloads,
	} {
		if values == nil {
			return fmt.Errorf("missing %s", family)
		}
		if len(values) != 0 {
			return fmt.Errorf("non-empty %s", family)
		}
	}
	if len(d.Members) != d.Counts.Members || !sort.StringsAreSorted(d.Members) {
		return errors.New("members are not exactly sorted")
	}
	if _, err := schema54approval.MemberIdentitySHA256V1(d.Members); err != nil {
		return err
	}
	return nil
}

func migrationCollectionSHA(path string) (string, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, fmt.Errorf("open migration manifest: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxMigrationManifestBytesV1+1))
	if err != nil {
		return "", 0, fmt.Errorf("read migration manifest: %w", err)
	}
	if len(raw) > maxMigrationManifestBytesV1 {
		return "", 0, errors.New("migration manifest exceeds size limit")
	}
	if !utf8.Valid(raw) {
		return "", 0, errors.New("migration manifest is not valid UTF-8")
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' || bytes.Contains(raw, []byte{'\r'}) {
		return "", 0, errors.New("migration manifest must be canonical LF text with a final newline")
	}
	var lines []string
	s := bufio.NewScanner(bytes.NewReader(raw))
	for s.Scan() {
		line := s.Text()
		if !migrationLineV1.MatchString(line) {
			return "", 0, errors.New("invalid migration manifest line")
		}
		lines = append(lines, line)
	}
	if err := s.Err(); err != nil {
		return "", 0, fmt.Errorf("scan migration manifest: %w", err)
	}
	if len(lines) != 54 {
		return "", 0, fmt.Errorf("migration manifest cardinality %d, want 54", len(lines))
	}
	for i, line := range lines {
		if !strings.HasPrefix(line, fmt.Sprintf("%06d_", i+1)) {
			return "", 0, errors.New("migration manifest is not exact 001..054 order")
		}
	}
	// Each line contains the exact filename and that file's SHA-256. Hashing
	// the ordered document binds the collection and every per-file digest.
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:]), len(lines), nil
}
