import { reactive } from 'vue'

import type { StepUpChallengeResponse } from '@/api/types'
import type { StepUpCodePrompt } from '@/api/stepUp'

// A tiny app-level controller that lets any caller (via withStepUp's
// promptForCode) request a TOTP code through a single shared modal, without
// each page having to own a dialog. StepUpDialog.vue renders this state.

interface PendingPrompt {
  challenge: StepUpChallengeResponse
  resolve: (code: string) => void
  reject: (reason: unknown) => void
}

interface StepUpControllerState {
  visible: boolean
  challenge: StepUpChallengeResponse | null
  submitting: boolean
  errorMessage: string | null
}

export class StepUpCancelledError extends Error {
  constructor() {
    super('step-up cancelled by operator')
    this.name = 'StepUpCancelledError'
  }
}

export const stepUpState = reactive<StepUpControllerState>({
  visible: false,
  challenge: null,
  submitting: false,
  errorMessage: null,
})

let pending: PendingPrompt | null = null

/**
 * The StepUpCodePrompt passed to withStepUp(): open the modal and resolve with
 * the code the operator enters (or reject if they cancel). Only one prompt can
 * be active at a time, matching the one-write-at-a-time UX.
 */
export const promptForStepUpCode: StepUpCodePrompt = (challenge) =>
  new Promise<string>((resolve, reject) => {
    if (pending) {
      reject(new Error('another step-up prompt is already open'))
      return
    }
    pending = { challenge, resolve, reject }
    stepUpState.challenge = challenge
    stepUpState.errorMessage = null
    stepUpState.submitting = false
    stepUpState.visible = true
  })

/** Called by the dialog when the operator submits a code. */
export function submitStepUpCode(code: string): void {
  if (!pending) {
    return
  }
  const resolver = pending.resolve
  pending = null
  stepUpState.visible = false
  stepUpState.submitting = false
  resolver(code)
}

/** Called by the dialog when the operator cancels or dismisses it. */
export function cancelStepUp(): void {
  if (!pending) {
    return
  }
  const rejecter = pending.reject
  pending = null
  stepUpState.visible = false
  stepUpState.submitting = false
  rejecter(new StepUpCancelledError())
}

/** Surface a retryable error (e.g. STEP_UP_REJECTED) inside the same modal. */
export function markStepUpError(message: string): void {
  stepUpState.errorMessage = message
  stepUpState.submitting = false
}
