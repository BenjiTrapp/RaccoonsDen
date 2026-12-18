package k8srecon

import (
	"fmt"
	"strings"
)

// stringsBuilder is a strings.Builder with a printf-style line helper. A tiny
// local type rather than fmt.Fprintf calls everywhere, so the summary reads as
// the layout it produces.
type stringsBuilder struct{ sb strings.Builder }

func (b *stringsBuilder) line(format string, args ...any) {
	fmt.Fprintf(&b.sb, format, args...)
	b.sb.WriteByte('\n')
}

func (b *stringsBuilder) String() string { return b.sb.String() }
