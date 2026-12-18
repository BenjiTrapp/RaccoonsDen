package lateral

import "internal/sync-mesh/pkg/scope"

// The scope guard moved to pkg/scope: it is a generic P5 blast-radius primitive
// and keeping it here forced anything that merely wanted to CHECK a scope to link
// the SMB client (and go-smb2) with it. These aliases keep every existing call
// site — including the controller's — compiling unchanged.
//
// New code should use pkg/scope directly; only code that is already inside the
// `lateral` capability has a reason to reach for these.

// ScopeGuard is an alias of scope.Guard (see pkg/scope).
type ScopeGuard = scope.Guard

// NewScopeGuard builds a default-deny guard from allowlist entries. Thin wrapper
// around scope.NewGuard.
func NewScopeGuard(entries []string) (*ScopeGuard, error) { return scope.NewGuard(entries) }
