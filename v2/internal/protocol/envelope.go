package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
)

// ErrorCode identifies machine-actionable failure categories for AI agents.
type ErrorCode string

const (
	ErrInvalidArgument     ErrorCode = "INVALID_ARGUMENT"
	ErrNotFound            ErrorCode = "NOT_FOUND"
	ErrSchemaValidation    ErrorCode = "SCHEMA_VALIDATION_FAILED"
	ErrCycleDetected       ErrorCode = "DAG_CYCLE_DETECTED"
	ErrSubgraphLocked      ErrorCode = "SUBGRAPH_LOCKED"
	ErrClaimConflict       ErrorCode = "SUBGRAPH_CLAIM_CONFLICT"
	ErrFencingMismatch     ErrorCode = "FENCING_TOKEN_MISMATCH"
	ErrPolicyBlocked       ErrorCode = "POLICY_BLOCKED"
	ErrApprovalRequired    ErrorCode = "APPROVAL_REQUIRED"
	ErrPlanDigestMismatch  ErrorCode = "PLAN_DIGEST_MISMATCH"
	ErrIdempotencyConflict ErrorCode = "IDEMPOTENCY_CONFLICT"
	ErrIdempotencyInProg   ErrorCode = "IDEMPOTENCY_IN_PROGRESS"
	ErrOracleFailed        ErrorCode = "ORACLE_VERIFICATION_FAILED"
	ErrProviderDiagnostic  ErrorCode = "PROVIDER_DIAGNOSTIC"
	ErrTxStateInvalid      ErrorCode = "TX_STATE_INVALID"
	ErrRollbackConflict    ErrorCode = "ROLLBACK_CONFLICT"
	ErrRebaseConflict      ErrorCode = "REBASE_CONFLICT"
	ErrInternal            ErrorCode = "INTERNAL_ERROR"
)

// AgentError is a structured, machine-actionable error returned by every v2 primitive.
type AgentError struct {
	Code            ErrorCode `json:"error_code"`
	Message         string    `json:"message"`
	Retryable       bool      `json:"retryable"`
	RetryAfterSec   int64     `json:"retry_after_sec,omitempty"`
	SuggestedAction string    `json:"suggested_action,omitempty"`
	Details         any       `json:"details,omitempty"`
}

func (e *AgentError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func NewError(code ErrorCode, msg string, retryable bool, suggestedAction string, details any) *AgentError {
	return &AgentError{
		Code:            code,
		Message:         msg,
		Retryable:       retryable,
		SuggestedAction: suggestedAction,
		Details:         details,
	}
}

func WithRetryAfter(err *AgentError, sec int64) *AgentError {
	err.RetryAfterSec = sec
	return err
}

// Envelope is the uniform machine-first JSON response returned by CLI `--json` and MCP tools.
type Envelope struct {
	OK    bool        `json:"ok"`
	Data  any         `json:"data,omitempty"`
	Error *AgentError `json:"error,omitempty"`
}

func OK(data any) Envelope {
	return Envelope{OK: true, Data: data}
}

func Fail(err error) Envelope {
	if err == nil {
		return OK(nil)
	}
	var ae *AgentError
	if errors.As(err, &ae) {
		return Envelope{OK: false, Error: ae}
	}
	return Envelope{
		OK: false,
		Error: &AgentError{
			Code:            ErrInternal,
			Message:         err.Error(),
			Retryable:       false,
			SuggestedAction: "inspect_error",
		},
	}
}

func (e Envelope) MarshalPretty() ([]byte, error) {
	return json.MarshalIndent(e, "", "  ")
}
