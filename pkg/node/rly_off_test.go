//go:build !relayalt

package node

// WHAT `-transport rly` DOES ON A KIT BUILT WITHOUT THE TAG.
//
// It must say so, at startup, with pkg/command's capability-unavailable prefix
// — not fail to compile, and not come up on some other transport. An unknown
// -transport value is already fatal in rascal; a KNOWN one whose transport is
// not in the build has to be just as fatal, because the alternative is a kit
// that reports itself healthy while being reachable by nobody.
//
// The refusal lands on rlymesh.Register, which NewNode calls before it builds
// anything. That is earlier than the sibling overlay's, which gets as far as
// libp2p.New before its stub constructor answers; earlier is better here and
// is a consequence of the Register call site rather than a separate decision.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/rlymesh"
)

func TestRlyWithoutTheTagIsRefusedAtStartup(t *testing.T) {
	for _, mode := range relayModes {
		ctx, cancel := context.WithCancel(context.Background())
		n, err := NewNode(ctx, rlyCfg(mode))
		if err == nil {
			_ = n.Host().Close()
			cancel()
			t.Errorf("mode %s: NewNode succeeded in a build with no relay transport", transportNames[mode])
			continue
		}
		cancel()
		if !errors.Is(err, rlymesh.ErrNotCompiled) {
			t.Errorf("mode %s: err = %v, want rlymesh.ErrNotCompiled", transportNames[mode], err)
			continue
		}
		// The prefix the controller and the operator console key on to show a
		// missing capability rather than a crash. Asserted against
		// pkg/command's own source in pkg/rlymesh/errors_test.go, which is
		// where the error lives; pkg/command imports pkg/node, so an
		// in-package test here cannot name it at all.
		if !strings.HasPrefix(err.Error(), "capability-unavailable:") {
			t.Errorf("mode %s: error %q lacks the capability-unavailable prefix", transportNames[mode], err)
		}
	}
}

// The configuration is otherwise VALID, so the refusal above is about the
// build and not about the config. Without this, a validator that refused every
// relay config for some other reason would satisfy it.
func TestTheUntaggedRefusalIsAboutTheBuildAndNotTheConfig(t *testing.T) {
	for _, mode := range relayModes {
		if err := validateTransport(rlyCfg(mode)); err != nil {
			t.Errorf("mode %s: the config used above is itself invalid: %v", transportNames[mode], err)
		}
	}
}
