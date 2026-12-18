package reconcmd

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// SplitArgs tokenizes a raw arg string honouring single/double quotes, so an
// LDAP filter with spaces survives as one token. Unclosed quotes are an error
// rather than a silent truncation.
//
// It is a copy of pkg/command's unexported splitArgs, which this package cannot
// import (pkg/command links the mesh node) and which pkg/command cannot take
// from here without a nocap_recon agent linking this package. It is exported
// only so that pkg/command's TestSplitArgsAgreesWithReconcmd can hold the two
// equal.
func SplitArgs(raw string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inTok := false
	quote := byte(0)
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		switch {
		case quote != 0:
			if ch == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
		case ch == '\'' || ch == '"':
			quote = ch
			inTok = true
		case ch == ' ' || ch == '\t' || ch == '\n':
			if inTok {
				out = append(out, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteByte(ch)
			inTok = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unclosed %c quote in arguments", quote)
	}
	if inTok {
		out = append(out, cur.String())
	}
	return out, nil
}

// splitHostPort splits an optional "host:port" target, falling back to def when
// no port is present. It tolerates bare IPv6 without brackets.
//
// Copied from pkg/command's unexported helper of the same name when these
// commands moved out: pkg/reconcmd cannot import pkg/command, which links the
// mesh node. Unlike SplitArgs above it is NOT exported, because no test needs
// to hold two copies equal — pkg/command no longer has one.
func splitHostPort(target string, def int) (string, int) {
	h, p, err := net.SplitHostPort(target)
	if err != nil {
		return target, def
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		return target, def
	}
	return h, port
}
