package main

import (
	"reflect"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/evasion"
	"internal/sync-mesh/pkg/node"
)

// The mesh-transport presets must work by both routes an operator has: the
// launch line RascalFlags renders, and the preset written out as a -profile
// file. Each route goes through the same early check and resolve that main
// runs, so the startup errors (an unknown transport, an -ovl-* list under a
// non-overlay transport) are the real ones. Both routes must land on the same
// NodeConfig.
func TestMeshTransportPresetsWorkByFlagsAndByProfileFile(t *testing.T) {
	for _, name := range []string{"ratatoskr", "ratatoskr-hub"} {
		p, err := evasion.Get(name)
		if err != nil {
			t.Fatal(err)
		}

		args := p.Network.RascalFlags()
		fs, tf := parseFlags(t, bakedTransport{}, args...)
		if err := tf.early(visited(fs)); err != nil {
			t.Fatalf("%s: early check refuses the launch line %q: %v", name, strings.Join(args, " "), err)
		}
		byFlags, err := tf.resolve(visited(fs), nil)
		if err != nil {
			t.Fatalf("%s: rascal refuses its own launch line %q: %v", name, strings.Join(args, " "), err)
		}

		fs, tf = parseFlags(t, bakedTransport{})
		if err := tf.early(visited(fs)); err != nil {
			t.Fatalf("%s: early check with no flags: %v", name, err)
		}
		byFile, err := tf.resolve(visited(fs), profileFromYAML(t, p.Network))
		if err != nil {
			t.Fatalf("%s: rascal refuses the preset as a -profile file: %v", name, err)
		}

		for route, cfg := range map[string]node.NodeConfig{"flags": byFlags, "profile file": byFile} {
			if !isOverlayTransport(cfg.Transport) {
				t.Errorf("%s by %s: transport resolved to %v, want an overlay mode", name, route, cfg.Transport)
			}
			if got, want := strings.Join(cfg.YggListen, ","), strings.Join(p.Network.OvlListen, ","); got != want {
				t.Errorf("%s by %s: listen = %q, want %q", name, route, got, want)
			}
			if len(cfg.YggPeers) != 0 {
				t.Errorf("%s by %s: carries peers %v", name, route, cfg.YggPeers)
			}
		}
		if !reflect.DeepEqual(byFlags, byFile) {
			t.Errorf("%s: the two routes disagree:\n flags: %+v\n file:  %+v", name, byFlags, byFile)
		}
	}
}
