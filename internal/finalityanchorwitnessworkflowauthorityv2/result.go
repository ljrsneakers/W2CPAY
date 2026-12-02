package finalityanchorwitnessworkflowauthorityv2

import "crypto/subtle"

func NewAppliedResultV2(receipt EffectReceiptV2) (ResultV2, error) {
	receiptSHA, err := receipt.SHA256V2()
	if err != nil {
		return ResultV2{}, ErrResultInvariantV2
	}
	return newResultV2(ResultAppliedExactV2, receipt, receiptSHA), nil
}

func NewTerminalResultV2(status ResultStatusV2) (ResultV2, error) {
	if status != ResultManualConflictV2 && status != ResultUnavailableV2 && status != ResultUnknownCommitV2 {
		return ResultV2{}, ErrResultInvariantV2
	}
	return newResultV2(status, EffectReceiptV2{}, ""), nil
}

func newResultV2(status ResultStatusV2, receipt EffectReceiptV2, receiptSHA string) ResultV2 {
	seal := digestV2([]byte("W2CPAY_WORKFLOW_AUTHORITY_RESULT_V2\x00" + string(status) + "\x00" + receiptSHA))
	return ResultV2{binding: &resultBindingV2{status: status, receipt: receipt, seal: seal}}
}

func (value ResultV2) snapshotV2() (ResultStatusV2, EffectReceiptV2, error) {
	if value.binding == nil {
		return "", EffectReceiptV2{}, ErrResultInvariantV2
	}
	receiptSHA := ""
	if value.binding.status == ResultAppliedExactV2 {
		var err error
		receiptSHA, err = value.binding.receipt.SHA256V2()
		if err != nil {
			return "", EffectReceiptV2{}, ErrResultInvariantV2
		}
	} else if value.binding.status != ResultManualConflictV2 && value.binding.status != ResultUnavailableV2 && value.binding.status != ResultUnknownCommitV2 {
		return "", EffectReceiptV2{}, ErrResultInvariantV2
	}
	rebuilt := newResultV2(value.binding.status, value.binding.receipt, receiptSHA)
	if subtle.ConstantTimeCompare([]byte(rebuilt.binding.seal), []byte(value.binding.seal)) != 1 {
		return "", EffectReceiptV2{}, ErrResultInvariantV2
	}
	return value.binding.status, value.binding.receipt, nil
}

func (value ResultV2) StatusV2() (ResultStatusV2, error) {
	status, _, err := value.snapshotV2()
	return status, err
}

func (value ResultV2) ReceiptV2() (EffectReceiptV2, error) {
	status, receipt, err := value.snapshotV2()
	if err != nil || status != ResultAppliedExactV2 {
		return EffectReceiptV2{}, ErrResultInvariantV2
	}
	return receipt, nil
}
