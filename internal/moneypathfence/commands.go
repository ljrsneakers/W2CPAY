package moneypathfence

func newCommandData(commandID CommandID, root BusinessRootIdentity) (commandData, error) {
	if !commandID.valid() || !root.valid() {
		return commandData{}, ErrInvalidCommand
	}
	return commandData{commandID: commandID, root: root}, nil
}

func envelopeFor(kind CommandKind, data commandData) commandEnvelope {
	descriptor, _ := descriptorForKind(kind)
	envelope := commandEnvelope{
		descriptor: descriptor,
		commandID:  data.commandID,
		root:       data.root,
	}
	envelope.fingerprint = commandFingerprint(envelope)
	return envelope
}

func commandEnvelopeFrom(command Command) (commandEnvelope, error) {
	if isNil(command) || !validateRegistry() {
		return commandEnvelope{}, ErrInvalidCommand
	}
	envelope := command.moneyPathCommand()
	descriptor, found := descriptorForKind(envelope.descriptor.Kind)
	if !found || envelope.descriptor != descriptor || !envelope.commandID.valid() ||
		!envelope.root.valid() || envelope.fingerprint != commandFingerprint(envelope) {
		return commandEnvelope{}, ErrInvalidCommand
	}
	return envelope, nil
}

func newDiscoveryWindowMutationCommand(commandID CommandID, root BusinessRootIdentity) (DiscoveryWindowMutationCommand, error) {
	data, err := newCommandData(commandID, root)
	return DiscoveryWindowMutationCommand{data: data}, err
}

func NewDiscoveryWindowMutationCommand(commandID CommandID, root BusinessRootIdentity) (DiscoveryWindowMutationCommand, error) {
	return newDiscoveryWindowMutationCommand(commandID, root)
}
func (command DiscoveryWindowMutationCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandDiscoveryWindowMutation, command.data)
}

func NewDiscoveryObservationIngestionCommand(commandID CommandID, root BusinessRootIdentity) (DiscoveryObservationIngestionCommand, error) {
	data, err := newCommandData(commandID, root)
	return DiscoveryObservationIngestionCommand{data: data}, err
}
func (command DiscoveryObservationIngestionCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandDiscoveryObservationIngestion, command.data)
}

func NewDiscoveryAggregationCommand(commandID CommandID, root BusinessRootIdentity) (DiscoveryAggregationCommand, error) {
	data, err := newCommandData(commandID, root)
	return DiscoveryAggregationCommand{data: data}, err
}
func (command DiscoveryAggregationCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandDiscoveryAggregation, command.data)
}

func NewDiscoveryPromotionCommand(commandID CommandID, root BusinessRootIdentity) (DiscoveryPromotionCommand, error) {
	data, err := newCommandData(commandID, root)
	return DiscoveryPromotionCommand{data: data}, err
}
func (command DiscoveryPromotionCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandDiscoveryPromotion, command.data)
}

func NewFinalityProbeMutationCommand(commandID CommandID, root BusinessRootIdentity) (FinalityProbeMutationCommand, error) {
	data, err := newCommandData(commandID, root)
	return FinalityProbeMutationCommand{data: data}, err
}
func (command FinalityProbeMutationCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandFinalityProbeMutation, command.data)
}

func NewFinalityAttestationCommand(commandID CommandID, root BusinessRootIdentity) (FinalityAttestationCommand, error) {
	data, err := newCommandData(commandID, root)
	return FinalityAttestationCommand{data: data}, err
}
func (command FinalityAttestationCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandFinalityAttestation, command.data)
}

func NewFinalityEvaluationCommand(commandID CommandID, root BusinessRootIdentity) (FinalityEvaluationCommand, error) {
	data, err := newCommandData(commandID, root)
	return FinalityEvaluationCommand{data: data}, err
}
func (command FinalityEvaluationCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandFinalityEvaluation, command.data)
}

func NewFinalizedPaymentMatchCommand(commandID CommandID, root BusinessRootIdentity) (FinalizedPaymentMatchCommand, error) {
	data, err := newCommandData(commandID, root)
	return FinalizedPaymentMatchCommand{data: data}, err
}
func (command FinalizedPaymentMatchCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandFinalizedPaymentMatch, command.data)
}

func NewReorgContainmentCommand(commandID CommandID, root BusinessRootIdentity) (ReorgContainmentCommand, error) {
	data, err := newCommandData(commandID, root)
	return ReorgContainmentCommand{data: data}, err
}
func (command ReorgContainmentCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandReorgContainment, command.data)
}

func NewPaymentReconciliationCommand(commandID CommandID, root BusinessRootIdentity) (PaymentReconciliationCommand, error) {
	data, err := newCommandData(commandID, root)
	return PaymentReconciliationCommand{data: data}, err
}
func (command PaymentReconciliationCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandPaymentReconciliation, command.data)
}

func NewDiscoveryRecoveryCommand(commandID CommandID, root BusinessRootIdentity) (DiscoveryRecoveryCommand, error) {
	data, err := newCommandData(commandID, root)
	return DiscoveryRecoveryCommand{data: data}, err
}
func (command DiscoveryRecoveryCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandDiscoveryRecovery, command.data)
}

func NewManualReviewResolutionCommand(commandID CommandID, root BusinessRootIdentity) (ManualReviewResolutionCommand, error) {
	data, err := newCommandData(commandID, root)
	return ManualReviewResolutionCommand{data: data}, err
}
func (command ManualReviewResolutionCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandManualReviewResolution, command.data)
}

func NewInvoiceCreationCommand(commandID CommandID, root BusinessRootIdentity) (InvoiceCreationCommand, error) {
	data, err := newCommandData(commandID, root)
	return InvoiceCreationCommand{data: data}, err
}
func (command InvoiceCreationCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandInvoiceCreation, command.data)
}

func NewInvoiceCancellationCommand(commandID CommandID, root BusinessRootIdentity) (InvoiceCancellationCommand, error) {
	data, err := newCommandData(commandID, root)
	return InvoiceCancellationCommand{data: data}, err
}
func (command InvoiceCancellationCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandInvoiceCancellation, command.data)
}

func NewInvoiceExpirationCommand(commandID CommandID, root BusinessRootIdentity) (InvoiceExpirationCommand, error) {
	data, err := newCommandData(commandID, root)
	return InvoiceExpirationCommand{data: data}, err
}
func (command InvoiceExpirationCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandInvoiceExpiration, command.data)
}

func NewWalletConfigurationCommand(commandID CommandID, root BusinessRootIdentity) (WalletConfigurationCommand, error) {
	data, err := newCommandData(commandID, root)
	return WalletConfigurationCommand{data: data}, err
}
func (command WalletConfigurationCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandWalletConfiguration, command.data)
}

func NewChainAssetConfigurationCommand(commandID CommandID, root BusinessRootIdentity) (ChainAssetConfigurationCommand, error) {
	data, err := newCommandData(commandID, root)
	return ChainAssetConfigurationCommand{data: data}, err
}
func (command ChainAssetConfigurationCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandChainAssetConfiguration, command.data)
}

func NewActivationRevocationCommand(commandID CommandID, root BusinessRootIdentity) (ActivationRevocationCommand, error) {
	data, err := newCommandData(commandID, root)
	return ActivationRevocationCommand{data: data}, err
}
func (command ActivationRevocationCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandActivationRevocation, command.data)
}

func NewActivationImpactContainmentCommand(commandID CommandID, root BusinessRootIdentity) (ActivationImpactContainmentCommand, error) {
	data, err := newCommandData(commandID, root)
	return ActivationImpactContainmentCommand{data: data}, err
}
func (command ActivationImpactContainmentCommand) moneyPathCommand() commandEnvelope {
	return envelopeFor(CommandActivationImpactContainment, command.data)
}
