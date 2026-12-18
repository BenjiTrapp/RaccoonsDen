package command

// WHERE THE TRANSPORT AND THE LIVE LINKS COME FROM, AND WHY THROUGH A HOOK.
//
// `info` answers "what am I running on". Two things it could not answer were
// which transport this implant speaks and how its connections actually run
// right now — the first is a launch flag, the second is live session state, and
// both live in pkg/node.
//
// pkg/command CANNOT import pkg/node. It is the leaf: pkg/node pulls in libp2p
// and the whole transport stack, and the executor that registers `info` is
// compiled into contexts with no node behind them at all (BOF-side paths, the
// handler's own tests). An import there would drag the mesh into every one of
// them and invert the layering.
//
// So the node side SETS this, once, at startup. Unset means the two lines are
// ABSENT rather than guessed — which is the honest answer for a build with no
// node, and the same rule `info`'s Domain line already follows: an absent line
// means "could not tell", never a default.

// LinkInfo is how this implant is talking: the transport it was launched with,
// and a count of its live sessions by the route they actually take.
//
// The counts are sessions, not peers. One peer can hold more than one
// connection, and "how the connection runs" is a question about connections.
type LinkInfo struct {
	// Transport is the configured mode as the operator wrote it: tcp, ws,
	// both, ovl, ovl+tcp. Empty means the node never reported one.
	Transport string
	// Overlay and IP count live sessions whose address leads with the overlay
	// component, and the rest. A node bridging both carries both.
	Overlay int
	IP      int
}

// LinkFacts is set by the node side at startup. nil is a valid state and means
// `info` omits the transport lines entirely.
var LinkFacts func() LinkInfo

// linkLines renders the two `info` lines, or "" when there is nothing to say.
//
// Separate from Execute so the formatting is testable without a node, and so
// the one decision in here is visible: a node with a transport but no sessions
// yet says so ("none"), because an absent Links line would read as "this build
// cannot tell" when in fact it can and the answer is zero.
func linkLines() string {
	if LinkFacts == nil {
		return ""
	}
	li := LinkFacts()
	if li.Transport == "" {
		return ""
	}
	out := "Transport: " + li.Transport + "\n"
	switch {
	case li.Overlay == 0 && li.IP == 0:
		out += "Links:     none\n"
	case li.Overlay == 0:
		out += "Links:     " + plural(li.IP, "session") + " over IP\n"
	case li.IP == 0:
		out += "Links:     " + plural(li.Overlay, "session") + " over the overlay\n"
	default:
		// A bridge. Both numbers, because which half an operator is reaching
		// this node through is exactly what they cannot see from the outside.
		out += "Links:     " + plural(li.IP, "session") + " over IP, " +
			plural(li.Overlay, "session") + " over the overlay\n"
	}
	return out
}

func plural(n int, word string) string {
	s := itoa(n) + " " + word
	if n != 1 {
		s += "s"
	}
	return s
}

// itoa avoids pulling strconv in for one call site in a package this leafy.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
