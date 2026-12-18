// Command rustvec emits the key-derivation and mesh-name vectors the Rust core
// (core-rs) is checked against.
//
// It exists so that the Rust port is verified against a FILE, not against the Go
// code and not against anyone's reading of it. pkg/capmod/testdata/vectors.json,
// pkg/corecfg/testdata/vectors.json and pkg/command/testdata/refusal-vectors.json
// already work this way; the thing that made them work is that the Go side emits
// the vectors and both implementations are held to the file. The vectors are
// computed from pkg/keyderiv and pkg/node themselves, so the fixture cannot drift
// from the implementation: the Go test in this directory fails when the committed
// file no longer matches a fresh emission.
//
// Usage:
//
//	go run ./cmd/rustvec > core-rs/testdata/keyderiv-vectors.json
//	go test ./cmd/rustvec/ -run TestVectorsFileIsCurrent -update   # same, via the guard
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/protocol"

	"internal/sync-mesh/pkg/discovery"
	"internal/sync-mesh/pkg/keyderiv"
	"internal/sync-mesh/pkg/node"
)

type vectorFile struct {
	Note    string `json:"note"`
	AppSalt string `json:"app_salt"`
	// PSKs and Labels are listed explicitly, beside the product Keys holds, so a
	// reader can tell a file that lost half its keys from one that never had them.
	PSKs   []string    `json:"psks"`
	Labels []string    `json:"labels"`
	Keys   []keyVector `json:"keys"`
	Topics []topicVec  `json:"topics"`
	// Streams and Kad are the names a Rust peer must register to be reachable by
	// Go peers at all (core-rs/src/mesh.rs). Neither failing is loud: a wrong
	// stream id is "protocol not supported" on one feature, a wrong Kad name is
	// a DHT that bootstraps against nobody while everything else looks healthy.
	StreamLabels []streamLabel `json:"stream_labels"`
	Streams      []streamVec   `json:"streams"`
	Kad          []kadVec      `json:"kad"`
}

type streamLabel struct {
	Label    string `json:"label"`
	Fallback string `json:"fallback"`
}

type streamVec struct {
	PSK      string `json:"psk"`
	Label    string `json:"label"`
	Fallback string `json:"fallback"`
	Want     string `json:"want"`
}

type kadVec struct {
	PSK string `json:"psk"`
	// Ext is what dht.ProtocolExtension receives; Protocol is the name the DHT
	// then advertises on a real libp2p host, read back from that host's muxer.
	Ext      string `json:"ext"`
	Protocol string `json:"protocol"`
}

type keyVector struct {
	PSK   string `json:"psk"`
	Label string `json:"label"`
	Key32 string `json:"key32_hex"`
}

type topicVec struct {
	PSK   string `json:"psk"`
	Label string `json:"label"`
	Want  string `json:"want"`
}

// vectorPSKs covers the empty PSK (Go special-cases it in DeriveTopic and
// DeriveProtocolID), a plain passphrase, a one-byte one, and one with unicode, a
// tab and a newline — the bytes a port that normalises or trims its input gets
// wrong.
var vectorPSKs = []string{
	"correct horse battery staple",
	"",
	"x",
	"p@ss wörd 🦝 \t\n",
	"spike-psk",
}

// vectorLabels are every label the mesh derives a key or identifier from.
var vectorLabels = []string{
	"swarm", "envelope", "knock", "obfs", "topic", "mdns",
	"rendezvous", "dhtproto", "staging", "polling", "mesh-alarm",
	"opchat", "opchat-topic", "fs-handshake", "ipc",
	"proto:sync", "proto:file", "proto:via", "proto:socks",
}

// topicLabels are the labels callers actually hand to DeriveTopic: the default
// feed topic, the alarm channel (pkg/node/alarm.go) and the control channel
// (pkg/node/handoff.go). Under a PSK DeriveTopic ignores the argument, so all
// three yield one topic; the vectors pin that on purpose.
var topicLabels = []string{"update/feed/1.0.0", "mesh-alarm", "mesh-control"}

// streamLabels is every (label, fallback) pair a DeriveProtocolID call site in
// the tree uses. The fallback is what the call returns with an empty PSK, and it
// differs per call site, so it is data and not a rule. The Go test in this
// directory parses the tree and fails if a call site appears or changes that this
// list does not carry; "engagement-sync" is here because a hand enumeration that
// looked only at string-literal labels missed it (pkg/engsync passes a constant).
var streamLabels = []streamLabel{
	{"capmod", "/app/cm/1.0.0"},
	{"clip", "/app/clip/1.0.0"},
	{"engagement-sync", "/rd-engsync/1.0.0"},
	{"file", "/app/file/1.0.0"},
	{"intercept", "/app/xc/1.0.0"},
	{"logtap", "/app/lt/1.0.0"},
	{"rly-sig", "/rly-sig/1.0.0"},
	{"socks", "/libp2p/id/push/1.0.0/aux"},
	{"stream", "/app/stream/1.0.0"},
	{"sync", "/app/sync/1.0.0"},
	{"via", "/app/via/1.0.0"},
}

// kadProtocol asks a real libp2p host which DHT protocol it advertises once
// dht.ProtocolExtension(ext) is applied, so the vector is the name on the wire
// and not this file's idea of how prefix, extension and suffix concatenate.
func kadProtocol(ext string) (string, error) {
	h, err := libp2p.New(libp2p.NoListenAddrs)
	if err != nil {
		return "", err
	}
	defer h.Close()
	d, err := dht.New(h, dht.Mode(dht.ModeServer), dht.ProtocolExtension(protocol.ID(ext)))
	if err != nil {
		return "", err
	}
	defer d.Close()
	var found []string
	for _, p := range h.Mux().Protocols() {
		if strings.HasSuffix(string(p), "/kad/1.0.0") {
			found = append(found, string(p))
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("host advertises %d kad protocols %v for extension %q, want exactly 1", len(found), found, ext)
	}
	return found[0], nil
}

func build() vectorFile {
	v := vectorFile{
		Note: "Normative. Emitted by cmd/rustvec from pkg/keyderiv and pkg/node. " +
			"A second implementation is correct when it reproduces this file. " +
			"HKDF is Expand-only (never Extract), and DeriveTopic ignores its label under a non-empty PSK. " +
			"This file carries keyderiv vectors (keys, topics) AND mesh-name vectors (stream_labels, streams, kad); " +
			"the filename says only keyderiv and is kept for the churn a rename would cost. " +
			"streams are node.DeriveProtocolID per (psk, label) with each label's own empty-PSK fallback. " +
			"kad.protocol is read back from a real libp2p host after dht.ProtocolExtension(kad.ext), not concatenated here.",
		AppSalt: "sync-mesh/kdf/v1",
		PSKs:    vectorPSKs,
		Labels:  vectorLabels,

		StreamLabels: streamLabels,
	}
	for _, psk := range vectorPSKs {
		for _, label := range vectorLabels {
			k := keyderiv.Key32(psk, label)
			v.Keys = append(v.Keys, keyVector{PSK: psk, Label: label, Key32: hex.EncodeToString(k[:])})
		}
		for _, label := range topicLabels {
			v.Topics = append(v.Topics, topicVec{PSK: psk, Label: label, Want: node.DeriveTopic(psk, label)})
		}
		for _, sl := range streamLabels {
			v.Streams = append(v.Streams, streamVec{PSK: psk, Label: sl.Label, Fallback: sl.Fallback,
				Want: node.DeriveProtocolID(psk, sl.Label, sl.Fallback)})
		}
		ext := discovery.ProtocolExt(psk)
		name, err := kadProtocol(ext)
		if err != nil {
			panic(fmt.Sprintf("rustvec: kad protocol for psk %q: %v", psk, err))
		}
		v.Kad = append(v.Kad, kadVec{PSK: psk, Ext: ext, Protocol: name})
	}
	return v
}

func render() ([]byte, error) {
	b, err := json.MarshalIndent(build(), "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func main() {
	b, err := render()
	if err != nil {
		fmt.Fprintln(os.Stderr, "rustvec:", err)
		os.Exit(1)
	}
	os.Stdout.Write(b)
}
