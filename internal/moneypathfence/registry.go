package moneypathfence

import "strings"

const (
	discoveryExecutorLogin        = "w2cpay_discovery_executor_login"
	finalityExecutorLogin         = "w2cpay_finality_executor_login"
	matchExecutorLogin            = "w2cpay_match_executor_login"
	reorgExecutorLogin            = "w2cpay_reorg_executor_login"
	reconciliationExecutorLogin   = "w2cpay_reconciliation_executor_login"
	manualReviewExecutorLogin     = "w2cpay_manual_review_executor_login"
	invoiceExecutorLogin          = "w2cpay_invoice_executor_login"
	walletConfigExecutorLogin     = "w2cpay_wallet_config_executor_login"
	chainAssetConfigExecutorLogin = "w2cpay_chain_asset_config_executor_login"
	activationRevokerLogin        = "w2cpay_activation_revoker_login"
	activationImpactExecutorLogin = "w2cpay_activation_impact_executor_login"
)

func registryDescriptor(
	kind CommandKind,
	root RootKind,
	ownerCommand string,
	sessionUser string,
) CommandDescriptor {
	return CommandDescriptor{
		Kind:                        kind,
		RootKind:                    root,
		OwnerCommand:                ownerCommand,
		ResolverCommand:             RequiredResolverCommand,
		Isolation:                   IsolationSerializable,
		ResolverIsolation:           IsolationReadCommitted,
		RequiredSessionUser:         sessionUser,
		RequiredResolverSessionUser: RequiredResolverSessionUser,
		RequiredCurrentUser:         RequiredCurrentUser,
		CanonicalSearchPath:         CanonicalSearchPath,
		MaximumAttempts:             MaximumRetryAttempts,
		RetrySQLStates:              [2]string{SQLStateSerializationFailure, SQLStateDeadlockDetected},
		MinimumTargetCount:          1,
		MinimumMutationCount:        1,
		MinimumAuditCount:           1,
		MinimumOutboxCount:          1,
		RequiresIdempotencyLedger:   true,
		RequiresAuthoritativeScope:  true,
	}
}

// commandRegistry is the only command-kind inventory in this package. Tests
// derive their coverage from this registry instead of copying its enum values.
func commandRegistry() []CommandDescriptor {
	return []CommandDescriptor{
		registryDescriptor(CommandDiscoveryWindowMutation, RootDiscoveryWindow, "chain.execute_money_path_discovery_window_mutation_v1", discoveryExecutorLogin),
		registryDescriptor(CommandDiscoveryObservationIngestion, RootDiscoveryWindow, "chain.execute_money_path_discovery_observation_ingestion_v1", discoveryExecutorLogin),
		registryDescriptor(CommandDiscoveryAggregation, RootDiscoveryAggregation, "chain.execute_money_path_discovery_aggregation_v1", discoveryExecutorLogin),
		registryDescriptor(CommandDiscoveryPromotion, RootDiscoveryPromotion, "chain.execute_money_path_discovery_promotion_v1", discoveryExecutorLogin),
		registryDescriptor(CommandFinalityProbeMutation, RootFinalityProbe, "chain.execute_money_path_finality_probe_mutation_v1", finalityExecutorLogin),
		registryDescriptor(CommandFinalityAttestation, RootFinalityProbe, "chain.execute_money_path_finality_attestation_v1", finalityExecutorLogin),
		registryDescriptor(CommandFinalityEvaluation, RootBlockchainTransaction, "chain.execute_money_path_finality_evaluation_v1", finalityExecutorLogin),
		registryDescriptor(CommandFinalizedPaymentMatch, RootBlockchainTransaction, "payments.execute_money_path_finalized_match_v1", matchExecutorLogin),
		registryDescriptor(CommandReorgContainment, RootBlockchainTransaction, "payments.execute_money_path_reorg_containment_v1", reorgExecutorLogin),
		registryDescriptor(CommandPaymentReconciliation, RootReconciliationWorkItem, "payments.execute_money_path_reconciliation_v1", reconciliationExecutorLogin),
		registryDescriptor(CommandDiscoveryRecovery, RootDiscoveryRecoveryRequest, "chain.execute_money_path_discovery_recovery_v1", discoveryExecutorLogin),
		registryDescriptor(CommandManualReviewResolution, RootManualReviewCase, "payments.execute_money_path_manual_review_resolution_v1", manualReviewExecutorLogin),
		registryDescriptor(CommandInvoiceCreation, RootPaymentIntent, "payments.execute_money_path_invoice_creation_v1", invoiceExecutorLogin),
		registryDescriptor(CommandInvoiceCancellation, RootInvoice, "payments.execute_money_path_invoice_cancellation_v1", invoiceExecutorLogin),
		registryDescriptor(CommandInvoiceExpiration, RootInvoice, "payments.execute_money_path_invoice_expiration_v1", invoiceExecutorLogin),
		registryDescriptor(CommandWalletConfiguration, RootWallet, "wallet.execute_money_path_wallet_configuration_v1", walletConfigExecutorLogin),
		registryDescriptor(CommandChainAssetConfiguration, RootChainAsset, "chain.execute_money_path_chain_asset_configuration_v1", chainAssetConfigExecutorLogin),
		registryDescriptor(CommandActivationRevocation, RootActivationAttestation, "chain.execute_money_path_activation_revocation_v1", activationRevokerLogin),
		registryDescriptor(CommandActivationImpactContainment, RootActivationImpactAssessment, "chain.execute_money_path_activation_impact_containment_v1", activationImpactExecutorLogin),
	}
}

func RegisteredCommandDescriptors() []CommandDescriptor {
	registry := commandRegistry()
	return append([]CommandDescriptor(nil), registry...)
}

func descriptorForKind(kind CommandKind) (CommandDescriptor, bool) {
	for _, descriptor := range commandRegistry() {
		if descriptor.Kind == kind {
			return descriptor, true
		}
	}
	return CommandDescriptor{}, false
}

func validateRegistry() bool {
	registry := commandRegistry()
	if len(registry) == 0 {
		return false
	}
	seenKinds := make(map[CommandKind]struct{}, len(registry))
	seenCommands := make(map[string]struct{}, len(registry))
	for _, descriptor := range registry {
		if descriptor.Kind == "" || descriptor.RootKind == "" ||
			!validOwnerCommand(descriptor.OwnerCommand) ||
			!validOwnerCommand(descriptor.ResolverCommand) ||
			descriptor.ResolverCommand != RequiredResolverCommand ||
			descriptor.Isolation != IsolationSerializable ||
			descriptor.ResolverIsolation != IsolationReadCommitted ||
			!validDatabaseIdentifier(descriptor.RequiredSessionUser) ||
			descriptor.RequiredSessionUser == RequiredResolverSessionUser ||
			descriptor.RequiredSessionUser == RequiredCurrentUser ||
			descriptor.RequiredResolverSessionUser != RequiredResolverSessionUser ||
			descriptor.RequiredCurrentUser != RequiredCurrentUser ||
			descriptor.CanonicalSearchPath != CanonicalSearchPath ||
			descriptor.MaximumAttempts != MaximumRetryAttempts ||
			descriptor.RetrySQLStates != [2]string{SQLStateSerializationFailure, SQLStateDeadlockDetected} ||
			descriptor.MinimumTargetCount == 0 ||
			descriptor.MinimumTargetCount > MaximumDerivedTargets ||
			descriptor.MinimumMutationCount == 0 ||
			descriptor.MinimumMutationCount > MaximumMutations ||
			descriptor.MinimumAuditCount == 0 ||
			descriptor.MinimumAuditCount > MaximumAuditEntries ||
			descriptor.MinimumOutboxCount == 0 ||
			descriptor.MinimumOutboxCount > MaximumOutboxEntries ||
			!descriptor.RequiresIdempotencyLedger ||
			!descriptor.RequiresAuthoritativeScope {
			return false
		}
		if _, exists := seenKinds[descriptor.Kind]; exists {
			return false
		}
		if _, exists := seenCommands[descriptor.OwnerCommand]; exists {
			return false
		}
		seenKinds[descriptor.Kind] = struct{}{}
		seenCommands[descriptor.OwnerCommand] = struct{}{}
	}
	return true
}

func validOwnerCommand(value string) bool {
	parts := strings.Split(value, ".")
	return len(parts) == 2 && validDatabaseIdentifier(parts[0]) &&
		validDatabaseIdentifier(parts[1])
}
