package migration

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	schema56PostgresAdminPlaneAuthorityClassifierQueryVersion  = "pg16-live-authority-inventory-v14"
	schema56PostgresAdminPlaneAuthorityClassifierPolicyVersion = "schema56-stop-classifier-v42"
)

var errSchema56PostgresAdminPlaneAuthorityClassifier = errors.New(
	"schema56 PostgreSQL admin-plane authority classification is unresolved",
)

type schema56PostgresAdminPlaneAuthorityDecisionClass uint8

const (
	schema56PostgresAdminPlaneAuthorityDecisionRetain schema56PostgresAdminPlaneAuthorityDecisionClass = iota + 1
	schema56PostgresAdminPlaneAuthorityDecisionMigrationOwner
	schema56PostgresAdminPlaneAuthorityDecisionObjectOwner
	schema56PostgresAdminPlaneAuthorityDecisionWriterCapability
	schema56PostgresAdminPlaneAuthorityDecisionWriterLogin
	schema56PostgresAdminPlaneAuthorityDecisionDirectGrantee
)

// schema56PostgresAdminPlaneAuthorityDecision binds one discovered catalog row
// to one role-classification decision. InputRowSHA256 must identify exactly one
// row in the same observation. The executor cannot provide stopped graph rows;
// those are derived only by the code-owned deterministic projector.
type schema56PostgresAdminPlaneAuthorityDecision struct {
	InputRowSHA256 [sha256.Size]byte
	Class          schema56PostgresAdminPlaneAuthorityDecisionClass
	Role           schema56PostgresRoleACLFenceRoleBinding
}

// schema56PostgresAdminPlaneAuthorityObservation is fresh catalog material,
// not authority. A concrete executor must read the complete reviewed query set
// in one pinned, read-only snapshot while the external lease and five control
// sessions remain held. The executor returns raw rows only; every decision is
// derived by the code-owned semantic policy. Discovery must fail instead of
// turning unresolved authority into sealable observation data.
type schema56PostgresAdminPlaneAuthorityObservation struct {
	QueryVersion string
	LiveRows     [][]string
}

type schema56PostgresAdminPlaneAuthorityClassifierPlan struct {
	queryVersion         string
	policyVersion        string
	queryManifestSHA256  [sha256.Size]byte
	policyManifestSHA256 [sha256.Size]byte
	factsSHA256          [sha256.Size]byte
}

type schema56PostgresAdminPlaneAuthorityClassifierExecutor interface {
	DiscoverFreshAuthority(
		context.Context,
		schema56PostgresAdminPlaneAuthorityClassifierPlan,
	) (schema56PostgresAdminPlaneAuthorityObservation, error)
}

// schema56PostgresAdminPlaneAuthorityClassifierReceipt is sealed comparison
// evidence. It is usable only by the fixed stop-chain invocation that owns the
// same external lease and cluster-drain receipt.
type schema56PostgresAdminPlaneAuthorityClassifierReceipt struct {
	targetDatabaseOID       uint32
	targetDatabaseName      string
	clusterSystemIdentifier string
	exactRosterSHA256       [sha256.Size]byte
	controlSessionsSHA256   [sha256.Size]byte
	clusterDrainSHA256      [sha256.Size]byte
	aclWriterSetSHA256      [sha256.Size]byte

	queryVersion         string
	policyVersion        string
	queryManifestSHA256  [sha256.Size]byte
	policyManifestSHA256 [sha256.Size]byte
	liveRowsSHA256       [sha256.Size]byte
	decisionsSHA256      [sha256.Size]byte
	unknownRowsSHA256    [sha256.Size]byte
	refusalRowsSHA256    [sha256.Size]byte
	outputFenceSHA256    [sha256.Size]byte

	migrationOwner       schema56PostgresRoleACLFenceRoleBinding
	isolatedObjectOwners []schema56PostgresRoleACLFenceRoleBinding
	writerCapabilities   []schema56PostgresRoleACLFenceRoleBinding
	writerLogins         []schema56PostgresRoleACLFenceRoleBinding
	directACLGrantees    []schema56PostgresRoleACLFenceRoleBinding

	expectedStoppedAuthorizationGraphRows   uint64
	expectedStoppedAuthorizationGraphSHA256 [sha256.Size]byte
	factsSHA256                             [sha256.Size]byte
}

type schema56PostgresAdminPlaneAuthorityClassifierCandidate struct {
	executor schema56PostgresAdminPlaneAuthorityClassifierExecutor
	plan     schema56PostgresAdminPlaneAuthorityClassifierPlan
}

func newSchema56PostgresAdminPlaneAuthorityClassifierCandidate(
	executor schema56PostgresAdminPlaneAuthorityClassifierExecutor,
) (*schema56PostgresAdminPlaneAuthorityClassifierCandidate, error) {
	if schema56PostgresExternalAdminPlaneNilInterface(executor) {
		return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	plan := schema56PostgresAdminPlaneAuthorityClassifierPlan{
		queryVersion:         schema56PostgresAdminPlaneAuthorityClassifierQueryVersion,
		policyVersion:        schema56PostgresAdminPlaneAuthorityClassifierPolicyVersion,
		queryManifestSHA256:  schema56PostgresAdminPlaneAuthorityQueryManifestSHA256(),
		policyManifestSHA256: schema56PostgresAdminPlaneAuthorityPolicyManifestSHA256(),
	}
	plan.factsSHA256 = schema56PostgresAdminPlaneAuthorityClassifierPlanSHA256(plan)
	return &schema56PostgresAdminPlaneAuthorityClassifierCandidate{
		executor: executor,
		plan:     plan,
	}, nil
}

func (classifier *schema56PostgresAdminPlaneAuthorityClassifierCandidate) classify(
	ctx context.Context,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	connection schema56DatabaseConnectionFenceReceipt,
	cluster schema56PostgresClusterAdmissionFenceReceipt,
	drain schema56PostgresClusterBackendDrainReceipt,
) (schema56PostgresAdminPlaneAuthorityClassifierReceipt, error) {
	if classifier == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidenceForChain(lease) != nil ||
		schema56DatabaseConnectionFenceValidateReceipt(connection) != nil ||
		schema56PostgresClusterAdmissionFenceValidateReceipt(cluster) != nil ||
		schema56PostgresClusterBackendDrainValidateReceipt(drain) != nil ||
		cluster.targetConnectionFenceReceipt.factsSHA256 != connection.factsSHA256 ||
		drain.clusterAdmissionFenceReceipt.factsSHA256 != cluster.factsSHA256 ||
		lease.targetDatabaseOID != connection.targetDatabaseOID ||
		lease.targetDatabaseName != connection.targetDatabaseName ||
		lease.clusterSystemID != connection.clusterSystemIdentifier ||
		lease.exactRosterSHA256 != schema56PostgresClusterAdmissionFenceRowsHash(cluster.finalRoster) {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{},
			errSchema56PostgresAdminPlaneAuthorityClassifier
	}

	observation, err := classifier.executor.DiscoverFreshAuthority(ctx, classifier.plan)
	if err != nil || ctx.Err() != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{},
			fmt.Errorf("%w: discovery", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	receipt, err := schema56PostgresAdminPlaneAuthorityClassifyObservation(
		classifier.plan,
		lease,
		connection,
		cluster,
		drain,
		observation,
	)
	if err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{},
			fmt.Errorf("%w: observation: %v", errSchema56PostgresAdminPlaneAuthorityClassifier, err)
	}
	if schema56PostgresAdminPlaneAuthorityClassifierValidateReceipt(receipt) != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{},
			fmt.Errorf("%w: receipt", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	return receipt, nil
}

func schema56PostgresAdminPlaneAuthorityClassifyObservation(
	plan schema56PostgresAdminPlaneAuthorityClassifierPlan,
	lease schema56PostgresExternalAdminPlaneLeaseEvidence,
	connection schema56DatabaseConnectionFenceReceipt,
	cluster schema56PostgresClusterAdmissionFenceReceipt,
	drain schema56PostgresClusterBackendDrainReceipt,
	observation schema56PostgresAdminPlaneAuthorityObservation,
) (schema56PostgresAdminPlaneAuthorityClassifierReceipt, error) {
	if observation.QueryVersion != plan.queryVersion || len(observation.LiveRows) == 0 {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{},
			fmt.Errorf(
				"%w: shape live=%d",
				errSchema56PostgresAdminPlaneAuthorityClassifier,
				len(observation.LiveRows),
			)
	}
	liveRows, err := schema56PostgresAdminPlaneAuthorityCanonicalRows(observation.LiveRows, false)
	if err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateObjectClasses(liveRows); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateQueryRows(liveRows, connection.targetDatabaseName); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateTargetDatabaseOwnerRow(
		liveRows, connection.targetDatabaseName,
	); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	roleDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(liveRows)
	if err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateSchemaOwnerRows(liveRows, roleDecisions); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateSchemaACLRows(liveRows); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateViewOwnerRows(liveRows, roleDecisions); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateViewACLRows(liveRows, roleDecisions); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateDefaultACLRows(liveRows); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateRoleSettingRows(
		liveRows, connection.targetDatabaseName, roleDecisions,
	); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateNonWriterRoleSettingRows(liveRows, roleDecisions); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateRetainedRoleAttributeRows(liveRows, roleDecisions); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateRoleMembershipRows(liveRows, roleDecisions); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateDatabaseAdmissionRows(
		liveRows, connection.targetDatabaseName, roleDecisions,
	); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateTargetDatabaseACLRows(
		liveRows, connection.targetDatabaseName, roleDecisions,
	); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateLiveRelationDMLRows(liveRows, roleDecisions); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateProtectedRelationGraphRows(liveRows, roleDecisions); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateApplicationRelationACLRows(liveRows, roleDecisions); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateProtectedColumnACLRows(liveRows); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateApplicationColumnACLRows(liveRows); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionExecutionRows(liveRows); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionOwnerRows(liveRows, roleDecisions); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionInventoryRows(liveRows, roleDecisions); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateApplicationFunctionAuthorityRows(liveRows, roleDecisions); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateRLSPolicyRows(liveRows); err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	policyDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyCoveredRows(
		liveRows, connection.targetDatabaseName, roleDecisions,
	)
	if err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{}, err
	}
	liveSet := make(map[[sha256.Size]byte]struct{}, len(liveRows))
	for _, row := range liveRows {
		digest := schema56CanonicalRowsSHA256([][]string{row})
		if _, exists := liveSet[digest]; exists {
			return schema56PostgresAdminPlaneAuthorityClassifierReceipt{},
				fmt.Errorf("%w: duplicate live row", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		liveSet[digest] = struct{}{}
	}

	if len(policyDecisions) != len(liveSet) {
		missing := make(map[string]int)
		for _, row := range liveRows {
			digest := schema56CanonicalRowsSHA256([][]string{row})
			if _, covered := policyDecisions[digest]; covered {
				continue
			}
			family := row[0]
			if family == "authorization-graph" && len(row) > 1 {
				family += "/" + row[1]
			}
			missing[family]++
		}
		families := make([]string, 0, len(missing))
		for family, count := range missing {
			families = append(families, fmt.Sprintf("%s=%d", family, count))
		}
		sort.Strings(families)
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{},
			fmt.Errorf("%w: incomplete code-owned decision coverage missing=%s", errSchema56PostgresAdminPlaneAuthorityClassifier, strings.Join(families, ","))
	}
	classifiedDecisions := make([]schema56PostgresAdminPlaneAuthorityDecision, 0, len(liveRows))
	var (
		migrationOwner       schema56PostgresRoleACLFenceRoleBinding
		isolatedObjectOwners []schema56PostgresRoleACLFenceRoleBinding
		writerCapabilities   []schema56PostgresRoleACLFenceRoleBinding
		writerLogins         []schema56PostgresRoleACLFenceRoleBinding
		directACLGrantees    []schema56PostgresRoleACLFenceRoleBinding
	)
	for _, row := range liveRows {
		digest := schema56CanonicalRowsSHA256([][]string{row})
		decision, exists := policyDecisions[digest]
		if !exists || decision.InputRowSHA256 != digest {
			return schema56PostgresAdminPlaneAuthorityClassifierReceipt{},
				fmt.Errorf("%w: missing code-owned decision", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		classifiedDecisions = append(classifiedDecisions, decision)
		if decision.Class != schema56PostgresAdminPlaneAuthorityDecisionRetain &&
			(decision.Role.OID == 0 || !schema56RoleNamePattern.MatchString(decision.Role.Name)) {
			return schema56PostgresAdminPlaneAuthorityClassifierReceipt{},
				fmt.Errorf("%w: invalid role decision", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
		switch decision.Class {
		case schema56PostgresAdminPlaneAuthorityDecisionRetain:
			if decision.Role != (schema56PostgresRoleACLFenceRoleBinding{}) {
				return schema56PostgresAdminPlaneAuthorityClassifierReceipt{},
					fmt.Errorf("%w: retain decision has role", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
		case schema56PostgresAdminPlaneAuthorityDecisionMigrationOwner:
			if migrationOwner != (schema56PostgresRoleACLFenceRoleBinding{}) {
				return schema56PostgresAdminPlaneAuthorityClassifierReceipt{},
					fmt.Errorf("%w: duplicate migration owner", errSchema56PostgresAdminPlaneAuthorityClassifier)
			}
			migrationOwner = decision.Role
		case schema56PostgresAdminPlaneAuthorityDecisionObjectOwner:
			isolatedObjectOwners = append(isolatedObjectOwners, decision.Role)
		case schema56PostgresAdminPlaneAuthorityDecisionWriterCapability:
			writerCapabilities = append(writerCapabilities, decision.Role)
		case schema56PostgresAdminPlaneAuthorityDecisionWriterLogin:
			writerLogins = append(writerLogins, decision.Role)
		case schema56PostgresAdminPlaneAuthorityDecisionDirectGrantee:
			directACLGrantees = append(directACLGrantees, decision.Role)
		default:
			return schema56PostgresAdminPlaneAuthorityClassifierReceipt{},
				fmt.Errorf("%w: invalid decision class", errSchema56PostgresAdminPlaneAuthorityClassifier)
		}
	}
	canonicalBindings := schema56PostgresAdminPlaneAuthorityCanonicalizeReceipt(
		schema56PostgresAdminPlaneAuthorityClassifierReceipt{
			migrationOwner:       migrationOwner,
			isolatedObjectOwners: isolatedObjectOwners,
			writerCapabilities:   writerCapabilities,
			writerLogins:         writerLogins,
			directACLGrantees:    directACLGrantees,
		},
	)
	projection, err := schema56PostgresAdminPlaneAuthorityProjectStoppedGraph(
		schema56PostgresRoleACLFenceInput{
			TargetDatabaseName:   connection.targetDatabaseName,
			MigrationOwner:       canonicalBindings.migrationOwner,
			IsolatedObjectOwners: canonicalBindings.isolatedObjectOwners,
			WriterCapabilities:   canonicalBindings.writerCapabilities,
			WriterLogins:         canonicalBindings.writerLogins,
			DirectACLGrantees:    canonicalBindings.directACLGrantees,
		},
		liveRows,
	)
	if err != nil {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{},
			fmt.Errorf("%w: stopped graph projection: %v", errSchema56PostgresAdminPlaneAuthorityClassifier, err)
	}

	receipt := schema56PostgresAdminPlaneAuthorityClassifierReceipt{
		targetDatabaseOID:                       connection.targetDatabaseOID,
		targetDatabaseName:                      connection.targetDatabaseName,
		clusterSystemIdentifier:                 connection.clusterSystemIdentifier,
		exactRosterSHA256:                       schema56PostgresClusterAdmissionFenceRowsHash(cluster.finalRoster),
		controlSessionsSHA256:                   schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(drain.allowlistedSessions),
		clusterDrainSHA256:                      drain.factsSHA256,
		aclWriterSetSHA256:                      lease.aclWriterSetSHA256,
		queryVersion:                            plan.queryVersion,
		policyVersion:                           plan.policyVersion,
		queryManifestSHA256:                     plan.queryManifestSHA256,
		policyManifestSHA256:                    plan.policyManifestSHA256,
		liveRowsSHA256:                          schema56CanonicalRowsSHA256(liveRows),
		decisionsSHA256:                         schema56PostgresAdminPlaneAuthorityDecisionsSHA256(classifiedDecisions),
		unknownRowsSHA256:                       schema56CanonicalRowsSHA256(nil),
		refusalRowsSHA256:                       schema56CanonicalRowsSHA256(nil),
		migrationOwner:                          migrationOwner,
		isolatedObjectOwners:                    isolatedObjectOwners,
		writerCapabilities:                      writerCapabilities,
		writerLogins:                            writerLogins,
		directACLGrantees:                       directACLGrantees,
		expectedStoppedAuthorizationGraphRows:   projection.rowCount,
		expectedStoppedAuthorizationGraphSHA256: projection.sha256,
	}
	receipt = schema56PostgresAdminPlaneAuthorityCanonicalizeReceipt(receipt)
	receipt.outputFenceSHA256 = schema56PostgresAdminPlaneAuthorityOutputFenceSHA256(receipt)
	if receipt.outputFenceSHA256 != lease.aclWriterSetSHA256 {
		return schema56PostgresAdminPlaneAuthorityClassifierReceipt{},
			fmt.Errorf("%w: writer set", errSchema56PostgresAdminPlaneAuthorityClassifier)
	}
	receipt.factsSHA256 = schema56PostgresAdminPlaneAuthorityClassifierReceiptSHA256(receipt)
	return receipt, nil
}

// schema56PostgresAdminPlaneAuthorityValidateObjectClasses is the code-owned
// closed-world gate for PostgreSQL authority classes that are not represented
// by ordinary role, function, relation, column, sequence, default-ACL or RLS
// edges. The executor may classify approved inventory rows as Retain, but it
// cannot retain an OBJECT_CLASS_REFUSAL or omit/alter one of the nine coverage
// assertions emitted by the frozen authorization-graph query.
func schema56PostgresAdminPlaneAuthorityValidateObjectClasses(rows [][]string) error {
	classes := schema56PostgresAdminPlaneObjectClassNames()
	seen := make(map[string]struct{}, len(classes))
	type extensionPolicy struct {
		version, namespace, relocatable string
	}
	extensions := map[string]extensionPolicy{
		"plpgsql":  {version: "1.0", namespace: "pg_catalog", relocatable: "false"},
		"citext":   {version: "1.6", namespace: "public", relocatable: "true"},
		"pgcrypto": {version: "1.3", namespace: "public", relocatable: "true"},
	}
	seenExtensions := make(map[string]struct{}, len(extensions))
	tablespaces := map[string]struct{}{"pg_default": {}, "pg_global": {}}
	seenTablespaces := make(map[string]struct{}, len(tablespaces))
	type languagePolicy struct {
		procedural       bool
		trusted          bool
		handlerPresent   bool
		inlinePresent    bool
		validatorPresent bool
	}
	languages := map[string]languagePolicy{
		"internal": {validatorPresent: true},
		"c":        {validatorPresent: true},
		"sql":      {trusted: true, validatorPresent: true},
		"plpgsql":  {procedural: true, trusted: true, handlerPresent: true, inlinePresent: true, validatorPresent: true},
	}
	seenLanguages := make(map[string]struct{}, len(languages))
	type typePolicy struct {
		extension string
		kind      string
		category  string
	}
	types := map[string]typePolicy{
		"public.citext": {extension: "citext", kind: "b", category: "S"},
	}
	seenTypes := make(map[string]struct{}, len(types))
	for _, row := range rows {
		if len(row) != 9 || row[0] != "authorization-graph" {
			continue
		}
		switch row[1] {
		case "EXTENSION_OWNER":
			expected, exists := extensions[row[2]]
			var metadata map[string]json.RawMessage
			var configPresent, conditionPresent bool
			if !exists || row[3] != expected.version ||
				(row[4] != "postgres" && row[4] != schema56PostgresExpectedMigrationRole) ||
				row[5] != expected.namespace || row[6] != "OWNER" || row[7] != expected.relocatable ||
				json.Unmarshal([]byte(row[8]), &metadata) != nil || len(metadata) != 2 ||
				json.Unmarshal(metadata["config_present"], &configPresent) != nil ||
				json.Unmarshal(metadata["condition_present"], &conditionPresent) != nil ||
				configPresent || conditionPresent {
				return fmt.Errorf(
					"%w: invalid PostgreSQL extension inventory",
					errSchema56PostgresAdminPlaneAuthorityClassifier,
				)
			}
			if _, duplicate := seenExtensions[row[2]]; duplicate {
				return fmt.Errorf(
					"%w: duplicate PostgreSQL extension inventory",
					errSchema56PostgresAdminPlaneAuthorityClassifier,
				)
			}
			seenExtensions[row[2]] = struct{}{}
		case "TABLESPACE_OWNER":
			_, expected := tablespaces[row[2]]
			var metadata map[string]json.RawMessage
			var optionsPresent bool
			if !expected || row[3] != "<EMPTY>" ||
				(row[4] != "postgres" && row[4] != schema56PostgresExpectedMigrationRole) ||
				row[5] != row[4] || row[6] != "OWNER" || row[7] != "true" ||
				json.Unmarshal([]byte(row[8]), &metadata) != nil || len(metadata) != 1 ||
				json.Unmarshal(metadata["options_present"], &optionsPresent) != nil || optionsPresent {
				return fmt.Errorf(
					"%w: invalid PostgreSQL tablespace inventory",
					errSchema56PostgresAdminPlaneAuthorityClassifier,
				)
			}
			if _, duplicate := seenTablespaces[row[2]]; duplicate {
				return fmt.Errorf(
					"%w: duplicate PostgreSQL tablespace inventory",
					errSchema56PostgresAdminPlaneAuthorityClassifier,
				)
			}
			seenTablespaces[row[2]] = struct{}{}
		case "TABLESPACE_ACL":
			return fmt.Errorf(
				"%w: PostgreSQL tablespace ACL is outside the frozen policy",
				errSchema56PostgresAdminPlaneAuthorityClassifier,
			)
		case "LANGUAGE_OWNER":
			expected, exists := languages[row[2]]
			var metadata map[string]json.RawMessage
			var procedural, trusted bool
			var handlerRaw, inlineRaw, validatorRaw string
			if json.Unmarshal([]byte(row[8]), &metadata) != nil || len(metadata) != 5 ||
				json.Unmarshal(metadata["procedural"], &procedural) != nil ||
				json.Unmarshal(metadata["trusted"], &trusted) != nil ||
				json.Unmarshal(metadata["handler"], &handlerRaw) != nil ||
				json.Unmarshal(metadata["inline"], &inlineRaw) != nil ||
				json.Unmarshal(metadata["validator"], &validatorRaw) != nil {
				return fmt.Errorf(
					"%w: invalid PostgreSQL language inventory",
					errSchema56PostgresAdminPlaneAuthorityClassifier,
				)
			}
			handler, handlerOK := schema56PostgresAdminPlaneAuthorityCatalogOID(handlerRaw)
			inline, inlineOK := schema56PostgresAdminPlaneAuthorityCatalogOID(inlineRaw)
			validator, validatorOK := schema56PostgresAdminPlaneAuthorityCatalogOID(validatorRaw)
			if !exists || row[3] != "<EMPTY>" ||
				(row[4] != "postgres" && row[4] != schema56PostgresExpectedMigrationRole) ||
				row[5] != row[4] || row[6] != "OWNER" || row[7] != "true" ||
				!handlerOK || !inlineOK || !validatorOK ||
				procedural != expected.procedural || trusted != expected.trusted ||
				(handler != 0) != expected.handlerPresent ||
				(inline != 0) != expected.inlinePresent ||
				(validator != 0) != expected.validatorPresent {
				return fmt.Errorf(
					"%w: invalid PostgreSQL language inventory",
					errSchema56PostgresAdminPlaneAuthorityClassifier,
				)
			}
			if _, duplicate := seenLanguages[row[2]]; duplicate {
				return fmt.Errorf(
					"%w: duplicate PostgreSQL language inventory",
					errSchema56PostgresAdminPlaneAuthorityClassifier,
				)
			}
			seenLanguages[row[2]] = struct{}{}
		case "LANGUAGE_ACL":
			return fmt.Errorf(
				"%w: PostgreSQL language ACL is outside the frozen policy",
				errSchema56PostgresAdminPlaneAuthorityClassifier,
			)
		case "TYPE_OWNER":
			expected, exists := types[row[2]]
			var metadata map[string]json.RawMessage
			var kind, category, namespace string
			if !exists || row[3] != expected.extension ||
				(row[4] != "postgres" && row[4] != schema56PostgresExpectedMigrationRole) ||
				row[5] != row[4] || row[6] != "OWNER" || row[7] != "true" ||
				json.Unmarshal([]byte(row[8]), &metadata) != nil || len(metadata) != 3 ||
				json.Unmarshal(metadata["kind"], &kind) != nil ||
				json.Unmarshal(metadata["category"], &category) != nil ||
				json.Unmarshal(metadata["namespace"], &namespace) != nil ||
				kind != expected.kind || category != expected.category || namespace != "public" {
				return fmt.Errorf(
					"%w: invalid PostgreSQL type inventory",
					errSchema56PostgresAdminPlaneAuthorityClassifier,
				)
			}
			if _, duplicate := seenTypes[row[2]]; duplicate {
				return fmt.Errorf(
					"%w: duplicate PostgreSQL type inventory",
					errSchema56PostgresAdminPlaneAuthorityClassifier,
				)
			}
			seenTypes[row[2]] = struct{}{}
		case "TYPE_ACL":
			return fmt.Errorf(
				"%w: PostgreSQL type ACL is outside the frozen policy",
				errSchema56PostgresAdminPlaneAuthorityClassifier,
			)
		case "OBJECT_CLASS_REFUSAL":
			return fmt.Errorf(
				"%w: PostgreSQL object class %q is outside the frozen policy",
				errSchema56PostgresAdminPlaneAuthorityClassifier,
				row[2],
			)
		case "OBJECT_CLASS_COVERAGE":
			expected, exists := schema56PostgresAdminPlaneObjectClassPolicy(row[2])
			if !exists || row[3] != "<EMPTY>" || row[4] != "<EMPTY>" || row[5] != "<EMPTY>" ||
				row[6] != expected || row[7] != "false" || row[8] != "{}" {
				return fmt.Errorf(
					"%w: invalid PostgreSQL object-class coverage",
					errSchema56PostgresAdminPlaneAuthorityClassifier,
				)
			}
			if _, duplicate := seen[row[2]]; duplicate {
				return fmt.Errorf(
					"%w: duplicate PostgreSQL object-class coverage",
					errSchema56PostgresAdminPlaneAuthorityClassifier,
				)
			}
			seen[row[2]] = struct{}{}
		}
	}
	if len(seen) != len(classes) {
		return fmt.Errorf(
			"%w: incomplete PostgreSQL object-class coverage",
			errSchema56PostgresAdminPlaneAuthorityClassifier,
		)
	}
	if len(seenExtensions) != len(extensions) {
		return fmt.Errorf(
			"%w: incomplete PostgreSQL extension inventory",
			errSchema56PostgresAdminPlaneAuthorityClassifier,
		)
	}
	if len(seenTablespaces) != len(tablespaces) {
		return fmt.Errorf(
			"%w: incomplete PostgreSQL tablespace inventory",
			errSchema56PostgresAdminPlaneAuthorityClassifier,
		)
	}
	if len(seenLanguages) != len(languages) {
		return fmt.Errorf(
			"%w: incomplete PostgreSQL language inventory",
			errSchema56PostgresAdminPlaneAuthorityClassifier,
		)
	}
	if len(seenTypes) != len(types) {
		return fmt.Errorf(
			"%w: incomplete PostgreSQL type inventory",
			errSchema56PostgresAdminPlaneAuthorityClassifier,
		)
	}
	return nil
}

func schema56PostgresAdminPlaneAuthorityCatalogOID(raw string) (uint32, bool) {
	value, err := strconv.ParseUint(raw, 10, 32)
	return uint32(value), err == nil && strconv.FormatUint(value, 10) == raw
}

func schema56PostgresAdminPlaneObjectClassNames() [9]string {
	return [9]string{
		"extensions",
		"foreign-data",
		"languages",
		"large-objects",
		"parameter-acls",
		"publications",
		"subscriptions",
		"tablespaces",
		"types-domains",
	}
}

func schema56PostgresAdminPlaneObjectClassCoverageRows() [][]string {
	classes := schema56PostgresAdminPlaneObjectClassNames()
	rows := make([][]string, 0, len(classes))
	for _, class := range classes {
		policy, _ := schema56PostgresAdminPlaneObjectClassPolicy(class)
		rows = append(rows, []string{
			"authorization-graph",
			"OBJECT_CLASS_COVERAGE",
			class,
			"<EMPTY>",
			"<EMPTY>",
			"<EMPTY>",
			policy,
			"false",
			"{}",
		})
	}
	return rows
}

func schema56PostgresAdminPlaneObjectClassPolicy(class string) (string, bool) {
	switch class {
	case "extensions":
		return "plpgsql-1.0-citext-1.6-pgcrypto-1.3-v1", true
	case "foreign-data", "large-objects", "parameter-acls", "publications", "subscriptions":
		return "zero-v1", true
	case "languages":
		return "internal-c-sql-plpgsql-default-acl-v1", true
	case "tablespaces":
		return "pg-default-pg-global-default-acl-v1", true
	case "types-domains":
		return "approved-extension-derived-only-v1", true
	default:
		return "", false
	}
}

func schema56PostgresAdminPlaneAuthorityClassifierValidateReceipt(
	receipt schema56PostgresAdminPlaneAuthorityClassifierReceipt,
) error {
	canonical := schema56PostgresAdminPlaneAuthorityCanonicalizeReceipt(receipt)
	if receipt.targetDatabaseOID == 0 || receipt.targetDatabaseName == "" ||
		!validPostgresSystemIdentifier(receipt.clusterSystemIdentifier) ||
		receipt.queryVersion != schema56PostgresAdminPlaneAuthorityClassifierQueryVersion ||
		receipt.policyVersion != schema56PostgresAdminPlaneAuthorityClassifierPolicyVersion ||
		receipt.queryManifestSHA256 != schema56PostgresAdminPlaneAuthorityQueryManifestSHA256() ||
		receipt.policyManifestSHA256 != schema56PostgresAdminPlaneAuthorityPolicyManifestSHA256() ||
		receipt.unknownRowsSHA256 != schema56CanonicalRowsSHA256(nil) ||
		receipt.refusalRowsSHA256 != schema56CanonicalRowsSHA256(nil) ||
		receipt.expectedStoppedAuthorizationGraphRows == 0 ||
		receipt.clusterDrainSHA256 == ([sha256.Size]byte{}) ||
		receipt.controlSessionsSHA256 == ([sha256.Size]byte{}) ||
		receipt.outputFenceSHA256 != receipt.aclWriterSetSHA256 ||
		!schema56PostgresAdminPlaneAuthorityReceiptIsCanonical(receipt, canonical) ||
		receipt.outputFenceSHA256 != schema56PostgresAdminPlaneAuthorityOutputFenceSHA256(receipt) ||
		receipt.factsSHA256 != schema56PostgresAdminPlaneAuthorityClassifierReceiptSHA256(receipt) {
		return errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	input := schema56PostgresRoleACLFenceInput{
		ConnectionFenceReceipt:                  schema56DatabaseConnectionFenceReceipt{},
		ClusterBackendDrainSHA256:               receipt.clusterDrainSHA256,
		TargetDatabaseOID:                       receipt.targetDatabaseOID,
		TargetDatabaseName:                      receipt.targetDatabaseName,
		TargetDatabaseOwner:                     schema56PostgresExpectedMigrationRole,
		ClusterSystemIdentifier:                 receipt.clusterSystemIdentifier,
		MigrationOwner:                          receipt.migrationOwner,
		IsolatedObjectOwners:                    receipt.isolatedObjectOwners,
		WriterCapabilities:                      receipt.writerCapabilities,
		WriterLogins:                            receipt.writerLogins,
		DirectACLGrantees:                       receipt.directACLGrantees,
		ClassifierManifestSHA256:                receipt.policyManifestSHA256,
		ExpectedStoppedAuthorizationGraphRows:   receipt.expectedStoppedAuthorizationGraphRows,
		ExpectedStoppedAuthorizationGraphSHA256: receipt.expectedStoppedAuthorizationGraphSHA256,
	}
	if schema56PostgresAdminPlaneAuthorityValidateBindings(input) != nil {
		return errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	return nil
}

func schema56PostgresAdminPlaneAuthorityValidateBindings(
	input schema56PostgresRoleACLFenceInput,
) error {
	if input.MigrationOwner.Name != schema56PostgresExpectedMigrationRole || input.MigrationOwner.OID == 0 {
		return errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	expectedOwners := []string{"w2cpay_state_owner", "w2cpay_table_owner"}
	if len(input.IsolatedObjectOwners) != len(expectedOwners) {
		return errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	for i, binding := range input.IsolatedObjectOwners {
		if binding.Name != expectedOwners[i] || binding.OID == 0 {
			return errSchema56PostgresAdminPlaneAuthorityClassifier
		}
	}
	expectedCapabilities := schema56WriterCapabilitiesInventory()
	if len(input.WriterCapabilities) != len(expectedCapabilities) {
		return errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	names := make([]string, 0, len(expectedCapabilities))
	for _, capability := range expectedCapabilities {
		names = append(names, capability.Role)
	}
	sort.Strings(names)
	for i, binding := range input.WriterCapabilities {
		if binding.Name != names[i] || binding.OID == 0 {
			return errSchema56PostgresAdminPlaneAuthorityClassifier
		}
	}
	loginSet := make(map[string]struct{}, len(input.WriterLogins))
	for _, login := range input.WriterLogins {
		if login.OID == 0 || !schema56RoleNamePattern.MatchString(login.Name) {
			return errSchema56PostgresAdminPlaneAuthorityClassifier
		}
		loginSet[login.Name] = struct{}{}
	}
	for _, name := range schema56FixedWriterLoginInventory() {
		if _, ok := loginSet[name]; !ok {
			return errSchema56PostgresAdminPlaneAuthorityClassifier
		}
	}
	return nil
}

func schema56PostgresAdminPlaneAuthorityCanonicalRows(rows [][]string, allowEmpty bool) ([][]string, error) {
	if len(rows) == 0 && !allowEmpty {
		return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	canonical := make([][]string, len(rows))
	for i, row := range rows {
		if len(row) == 0 {
			return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
		}
		canonical[i] = append([]string(nil), row...)
		for _, cell := range row {
			if cell == "" || len(cell) > 1<<20 {
				return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
			}
		}
	}
	sort.Slice(canonical, func(i, j int) bool {
		left := schema56CanonicalRowsSHA256([][]string{canonical[i]})
		right := schema56CanonicalRowsSHA256([][]string{canonical[j]})
		return string(left[:]) < string(right[:])
	})
	for i := 1; i < len(canonical); i++ {
		if schema56CanonicalRowsSHA256([][]string{canonical[i-1]}) ==
			schema56CanonicalRowsSHA256([][]string{canonical[i]}) {
			return nil, errSchema56PostgresAdminPlaneAuthorityClassifier
		}
	}
	return canonical, nil
}

func schema56PostgresAdminPlaneAuthorityCanonicalizeReceipt(
	receipt schema56PostgresAdminPlaneAuthorityClassifierReceipt,
) schema56PostgresAdminPlaneAuthorityClassifierReceipt {
	canonical := receipt
	canonical.isolatedObjectOwners = append([]schema56PostgresRoleACLFenceRoleBinding(nil), receipt.isolatedObjectOwners...)
	canonical.writerCapabilities = append([]schema56PostgresRoleACLFenceRoleBinding(nil), receipt.writerCapabilities...)
	canonical.writerLogins = append([]schema56PostgresRoleACLFenceRoleBinding(nil), receipt.writerLogins...)
	canonical.directACLGrantees = append([]schema56PostgresRoleACLFenceRoleBinding(nil), receipt.directACLGrantees...)
	for _, bindings := range [][]schema56PostgresRoleACLFenceRoleBinding{
		canonical.isolatedObjectOwners,
		canonical.writerCapabilities,
		canonical.writerLogins,
		canonical.directACLGrantees,
	} {
		sort.Slice(bindings, func(i, j int) bool { return bindings[i].Name < bindings[j].Name })
	}
	return canonical
}

func schema56PostgresAdminPlaneAuthorityReceiptIsCanonical(
	receipt, canonical schema56PostgresAdminPlaneAuthorityClassifierReceipt,
) bool {
	return schema56PostgresRoleACLFenceBindingsEqual(receipt.isolatedObjectOwners, canonical.isolatedObjectOwners) &&
		schema56PostgresRoleACLFenceBindingsEqual(receipt.writerCapabilities, canonical.writerCapabilities) &&
		schema56PostgresRoleACLFenceBindingsEqual(receipt.writerLogins, canonical.writerLogins) &&
		schema56PostgresRoleACLFenceBindingsEqual(receipt.directACLGrantees, canonical.directACLGrantees)
}

func schema56PostgresAdminPlaneAuthorityQueryManifestSHA256() [sha256.Size]byte {
	return schema56CanonicalRowsSHA256(schema56PostgresAdminPlaneAuthorityQueries())
}

func schema56PostgresAdminPlaneAuthorityQueries() [][]string {
	return [][]string{
		{"resolve-writer-roster", schema56ResolveWriterRosterSQL()},
		{"function-inventory", schema56FunctionInventorySQL()},
		{"relation-acl-inventory", schema56RelationACLInventorySQL()},
		{"function-acl-discovery", schema56FunctionACLGranteeDiscoverySQL()},
		{"live-function-execution", schema56LiveFunctionExecutionDiscoverySQL()},
		{"relation-dml-discovery", schema56RelationDMLGranteeDiscoverySQL()},
		{"live-relation-dml", schema56LiveRelationDMLDiscoverySQL()},
		{"column-sequence-default-acl", schema56ColumnSequenceDefaultACLInventorySQL()},
		{"database-admission", schema56DatabaseAdmissionInventorySQL()},
		{"authorization-graph", schema56AuthorizationGraphInventorySQL()},
	}
}

func schema56PostgresAdminPlaneAuthorityClassifierPlanSHA256(
	plan schema56PostgresAdminPlaneAuthorityClassifierPlan,
) [sha256.Size]byte {
	return schema56PostgresAdminPlaneAuthorityHash("plan/v2", func(writeString func(string), writeUint64 func(uint64), digest interface{ Write([]byte) (int, error) }) {
		writeString(plan.queryVersion)
		writeString(plan.policyVersion)
		_, _ = digest.Write(plan.queryManifestSHA256[:])
		_, _ = digest.Write(plan.policyManifestSHA256[:])
	})
}

func schema56PostgresAdminPlaneAuthorityDecisionsSHA256(
	decisions []schema56PostgresAdminPlaneAuthorityDecision,
) [sha256.Size]byte {
	return schema56PostgresAdminPlaneAuthorityHash("decisions/v1", func(writeString func(string), writeUint64 func(uint64), digest interface{ Write([]byte) (int, error) }) {
		writeUint64(uint64(len(decisions)))
		for _, decision := range decisions {
			_, _ = digest.Write(decision.InputRowSHA256[:])
			writeUint64(uint64(decision.Class))
			writeString(decision.Role.Name)
			writeUint64(uint64(decision.Role.OID))
		}
	})
}

func schema56PostgresAdminPlaneAuthorityOutputFenceSHA256(
	receipt schema56PostgresAdminPlaneAuthorityClassifierReceipt,
) [sha256.Size]byte {
	return schema56PostgresAdminPlaneAuthorityHash("output-fence/v1", func(writeString func(string), writeUint64 func(uint64), digest interface{ Write([]byte) (int, error) }) {
		writeBinding := func(class schema56PostgresAdminPlaneAuthorityDecisionClass, binding schema56PostgresRoleACLFenceRoleBinding) {
			writeUint64(uint64(class))
			writeString(binding.Name)
			writeUint64(uint64(binding.OID))
		}
		writeBinding(schema56PostgresAdminPlaneAuthorityDecisionMigrationOwner, receipt.migrationOwner)
		for _, binding := range receipt.isolatedObjectOwners {
			writeBinding(schema56PostgresAdminPlaneAuthorityDecisionObjectOwner, binding)
		}
		for _, binding := range receipt.writerCapabilities {
			writeBinding(schema56PostgresAdminPlaneAuthorityDecisionWriterCapability, binding)
		}
		for _, binding := range receipt.writerLogins {
			writeBinding(schema56PostgresAdminPlaneAuthorityDecisionWriterLogin, binding)
		}
		for _, binding := range receipt.directACLGrantees {
			writeBinding(schema56PostgresAdminPlaneAuthorityDecisionDirectGrantee, binding)
		}
	})
}

func schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(
	sessions []postgresControlSessionIdentity,
) [sha256.Size]byte {
	return schema56PostgresAdminPlaneAuthorityHash("control-sessions/v1", func(writeString func(string), writeUint64 func(uint64), _ interface{ Write([]byte) (int, error) }) {
		writeUint64(uint64(len(sessions)))
		for _, session := range sessions {
			schema56DatabaseConnectionFenceHashIdentity(writeString, writeUint64, session)
		}
	})
}

func schema56PostgresAdminPlaneAuthorityClassifierReceiptSHA256(
	receipt schema56PostgresAdminPlaneAuthorityClassifierReceipt,
) [sha256.Size]byte {
	return schema56PostgresAdminPlaneAuthorityHash("receipt/v2", func(writeString func(string), writeUint64 func(uint64), digest interface{ Write([]byte) (int, error) }) {
		writeUint64(uint64(receipt.targetDatabaseOID))
		writeString(receipt.targetDatabaseName)
		writeString(receipt.clusterSystemIdentifier)
		for _, value := range [][sha256.Size]byte{
			receipt.exactRosterSHA256,
			receipt.controlSessionsSHA256,
			receipt.clusterDrainSHA256,
			receipt.aclWriterSetSHA256,
			receipt.queryManifestSHA256,
			receipt.policyManifestSHA256,
			receipt.liveRowsSHA256,
			receipt.decisionsSHA256,
			receipt.unknownRowsSHA256,
			receipt.refusalRowsSHA256,
			receipt.outputFenceSHA256,
			receipt.expectedStoppedAuthorizationGraphSHA256,
		} {
			_, _ = digest.Write(value[:])
		}
		writeString(receipt.queryVersion)
		writeString(receipt.policyVersion)
		writeUint64(receipt.expectedStoppedAuthorizationGraphRows)
		writeString(receipt.migrationOwner.Name)
		writeUint64(uint64(receipt.migrationOwner.OID))
	})
}

func schema56PostgresAdminPlaneAuthorityHash(
	domain string,
	write func(func(string), func(uint64), interface{ Write([]byte) (int, error) }),
) [sha256.Size]byte {
	digest := sha256.New()
	writeString := func(value string) {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(value)))
		_, _ = digest.Write(length[:])
		_, _ = digest.Write([]byte(value))
	}
	writeUint64 := func(value uint64) {
		var encoded [8]byte
		binary.BigEndian.PutUint64(encoded[:], value)
		_, _ = digest.Write(encoded[:])
	}
	writeString("w2cpay/schema56/admin-plane-authority-classifier/" + domain)
	write(writeString, writeUint64, digest)
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func schema56PostgresExternalAdminPlaneValidateLeaseEvidenceForChain(
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) error {
	if evidence.phase != schema56PostgresAdminPlaneChanging || !evidence.admissionClosed ||
		evidence.renewalSequence == 0 ||
		evidence.factsSHA256 != schema56PostgresExternalAdminPlaneLeaseEvidenceSHA256(evidence) {
		return errSchema56PostgresAdminPlaneAuthorityClassifier
	}
	return nil
}
