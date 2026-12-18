//go:build relayalt

package rlymesh

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"

	"internal/sync-mesh/pkg/keyderiv"
)

// ProtocolCode is the multiaddr code of the relay flag protocol. It lies in the
// multicodec private-use range (0x300000-0x3FFFFF), which no assigned code can
// occupy, so it cannot collide with go-multiaddr's table. One past the sibling
// overlay transport's code, which is taken.
const ProtocolCode = 0x37A1C1

// defaultName is the protocol name when no PSK is set (dev fallback).
const defaultName = "rly"

var (
	// regOnce makes the registration attempt happen once per process, whatever
	// the number of call sites.
	regOnce sync.Once
	// regMu guards the two fields below. regOnce.Do only orders the goroutines
	// that call it; Multiaddr and friends read the recorded name without going
	// through Do, so the fields need a lock of their own.
	regMu   sync.Mutex
	regName string
	regErr  error
)

// ProtocolName returns the PSK-derived multiaddr protocol name, or "rly" when
// psk is empty. A fixed name would be the same string in every deployment and
// so a fleet-wide marker for anyone who collects one agent's addresses; derived,
// it says nothing outside the deployment that holds the PSK.
func ProtocolName(psk string) string {
	if psk == "" {
		return defaultName
	}
	return keyderiv.IDHex(psk, "rly-name", 6)
}

// Register adds the relay flag protocol to the process-global multiaddr table
// under ProtocolName(psk), and must be called exactly once, at startup, before
// any multiaddr is parsed anywhere in the process: go-multiaddr's protocol table
// is an unsynchronised package global, so a registration racing a
// ma.NewMultiaddr elsewhere is a data race.
//
// Every call after the first returns an error rather than silently succeeding.
// The table cannot be unregistered from, so a second caller's name can never
// take effect — it would believe it had configured a transport it had not, and
// a differing PSK would leave the two sides of a dial using different names.
// What that strictness costs a caller is one errors.Is: a call site that may
// legitimately run twice treats ErrAlreadyRegistered as success, and anything
// else as the startup failure it is.
//
// THE SENTINEL IS GATED ON THE NAME MATCHING, which is what makes that one
// errors.Is safe. A repeat that derived the SAME name is the benign case the
// sentinel stands for: the protocol the caller wanted is in the table. A
// repeat that derived a DIFFERENT one is the hazard the paragraph above
// describes, so it comes back as a plain error that names both and matches no
// sentinel — otherwise the recommended pattern would read precisely the
// differing-PSK case as success.
//
// It never panics: registering a duplicate is a startup failure of the whole
// agent, where a returned error is one failed transport.
//
// There is deliberately no init(): the name depends on the PSK, known only at
// runtime.
func Register(psk string) error {
	name := ProtocolName(psk)

	first := false
	regOnce.Do(func() {
		first = true
		regMu.Lock()
		defer regMu.Unlock()
		if err := registerFlag(name); err != nil {
			regErr = err
			return
		}
		regName = name
	})

	regMu.Lock()
	defer regMu.Unlock()
	if !first {
		if regErr != nil {
			return fmt.Errorf("rlymesh: multiaddr protocol registration already failed and cannot be retried: %w", regErr)
		}
		if name != regName {
			return fmt.Errorf("rlymesh: multiaddr protocol is registered as %q and cannot also be registered as %q; "+
				"the table has no removal, so the two call sites hold different PSKs and one of them is wrong", regName, name)
		}
		return fmt.Errorf("%w under %q; Register runs exactly once, at startup, before any multiaddr is parsed", ErrAlreadyRegistered, regName)
	}
	return regErr
}

// registerFlag adds the flag protocol to go-multiaddr's table under name. It
// asks the table for the name and the code before it calls ma.AddProtocol: a
// derived name can land on an entry go-multiaddr already owns, and a duplicate
// is not recoverable — the table has no removal, and go-multiaddr's own
// registration path panics on one. Callers hold regMu.
func registerFlag(name string) error {
	if p := ma.ProtocolWithName(name); p.Code != 0 {
		return fmt.Errorf("rlymesh: multiaddr protocol name %q is already taken by code 0x%X", name, p.Code)
	}
	if p := ma.ProtocolWithCode(ProtocolCode); p.Code != 0 {
		return fmt.Errorf("rlymesh: multiaddr protocol code 0x%X is already taken by %q", ProtocolCode, p.Name)
	}
	// Size 0: the flag carries no value, so it needs no transcoder. The address
	// itself stays in the /ip4 and /udp components go-multiaddr already
	// validates, and this marks it as one of ours rather than re-encoding it.
	err := ma.AddProtocol(ma.Protocol{
		Name:  name,
		Code:  ProtocolCode,
		VCode: ma.CodeToVarint(ProtocolCode),
		Size:  0,
		Path:  false,
	})
	if err != nil {
		return fmt.Errorf("rlymesh: register multiaddr protocol: %w", err)
	}
	return nil
}

// flagName returns the registered protocol name, or an error if Register has not
// run: without the table entry no address of ours can be built or parsed, and
// saying so is better than emitting one nobody can read back.
func flagName() (string, error) {
	regMu.Lock()
	defer regMu.Unlock()
	if regName == "" {
		return "", errors.New("rlymesh: multiaddr protocol is not registered")
	}
	return regName, nil
}

// Multiaddr returns /ip4/<A>/udp/<P>/<name> for a relayed address — the address
// the relay allocated, which is where peers send and so what this node
// advertises.
//
// IPv4 only: the relay allocates IPv4 relayed transport addresses, and an
// address shape nothing produces is one nothing has tested.
func Multiaddr(relayed *net.UDPAddr) (ma.Multiaddr, error) {
	if relayed == nil {
		return nil, errors.New("rlymesh: nil relayed address")
	}
	ip4 := relayed.IP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("rlymesh: relayed address %s is not IPv4", relayed)
	}
	if relayed.Port <= 0 || relayed.Port > 65535 {
		return nil, fmt.Errorf("rlymesh: relayed address port %d is out of range", relayed.Port)
	}
	name, err := flagName()
	if err != nil {
		return nil, err
	}
	s := "/ip4/" + ip4.String() + "/udp/" + strconv.Itoa(relayed.Port) + "/" + name
	m, err := ma.NewMultiaddr(s)
	if err != nil {
		return nil, fmt.Errorf("rlymesh: build multiaddr for %s: %w", relayed, err)
	}
	return m, nil
}

// FullMultiaddr returns Multiaddr(relayed) with /p2p/<id> appended — the form
// peer.AddrInfoFromP2pAddr parses, which is how a peer is handed both where to
// send and who is expected to answer.
func FullMultiaddr(relayed *net.UDPAddr, id peer.ID) (ma.Multiaddr, error) {
	if err := id.Validate(); err != nil {
		return nil, fmt.Errorf("rlymesh: peer ID: %w", err)
	}
	m, err := Multiaddr(relayed)
	if err != nil {
		return nil, err
	}
	p2p, err := ma.NewMultiaddr("/p2p/" + id.String())
	if err != nil {
		return nil, fmt.Errorf("rlymesh: build /p2p component for %s: %w", id, err)
	}
	return m.Encapsulate(p2p), nil
}

// RelayedFromMultiaddr extracts the relayed address from m, which must carry the
// flag component. Any /p2p suffix is ignored, so an address straight out of
// peer.AddrInfo works.
func RelayedFromMultiaddr(m ma.Multiaddr) (*net.UDPAddr, error) {
	if len(m) == 0 {
		return nil, errors.New("rlymesh: empty multiaddr")
	}
	if _, err := m.ValueForProtocol(ProtocolCode); err != nil {
		return nil, fmt.Errorf("rlymesh: %s carries no relay component: %w", m, err)
	}
	host, err := m.ValueForProtocol(ma.P_IP4)
	if err != nil {
		return nil, fmt.Errorf("rlymesh: %s carries no ip4 component: %w", m, err)
	}
	port, err := m.ValueForProtocol(ma.P_UDP)
	if err != nil {
		return nil, fmt.Errorf("rlymesh: %s carries no udp component: %w", m, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("rlymesh: %s has an unparseable ip4 component %q", m, host)
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		return nil, fmt.Errorf("rlymesh: %s has an unparseable udp port %q: %w", m, port, err)
	}
	return &net.UDPAddr{IP: ip, Port: p}, nil
}

// IsRelayAddr reports whether m is an address this transport can carry. It is
// exactly "RelayedFromMultiaddr succeeds", and that is a WEAKER statement than
// it looks: a CanDial built on it alone CAN say yes to an address the dialer
// then refuses.
//
// Two measured ways, both from the same probe:
//
//   - /ip4/52.114.237.110/udp/0/<flag> gives true here, and feeding the
//     resulting *net.UDPAddr back to Multiaddr fails with "relayed address
//     port 0 is out of range". RelayedFromMultiaddr reads the port with
//     strconv.Atoi and does not range-check it; Multiaddr does.
//   - /ip4/52.114.237.110/udp/53916/quic-v1/<flag> also gives true, because
//     ValueForProtocol returns the first match and is order-insensitive, so
//     the ip4/udp pair this reads belongs to another transport's inner layer.
//     Multiaddr then rebuilds it as /ip4/52.114.237.110/udp/53916/<flag> —
//     silently unlayered and not the address that arrived.
//
// So a CanDial has to make the port check and an exact-shape check of its own;
// this is the component-presence half and nothing more.
func IsRelayAddr(m ma.Multiaddr) bool {
	_, err := RelayedFromMultiaddr(m)
	return err == nil
}
