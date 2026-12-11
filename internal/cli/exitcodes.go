package cli

import "net/http"

// Deterministic exit codes for AI agent & automation orchestration (§2.3).
const (
	ExitOK                      = 0 // Operation succeeded, read OK, or --dry-run validation passed
	ExitError                   = 1 // Transport, network, or unexpected server error
	ExitValidationOrCapability  = 2 // Schema/flag validation error, intent_reason < 10 chars, anti-injection, or device_capabilities mismatch
	ExitPermissionOrBlastRadius = 3 // Permission denied, blast-radius violation, hard-coded denylist, frozen, or quarantined
	ExitDraftPendingApproval    = 4 // Draft created and awaiting human approval (Draft-Only HITL)
)

// ExitCodeForHTTPStatus maps WhySignage Core HTTP status codes to deterministic CLI exit codes.
func ExitCodeForHTTPStatus(statusCode int) int {
	switch statusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return ExitOK
	case http.StatusAccepted:
		return ExitDraftPendingApproval
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return ExitValidationOrCapability
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusLocked, http.StatusTooManyRequests, http.StatusPaymentRequired:
		return ExitPermissionOrBlastRadius
	default:
		if statusCode >= 400 && statusCode < 500 {
			return ExitValidationOrCapability
		}
		return ExitError
	}
}
