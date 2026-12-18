//go:build !nocap_privesc

package command

import "testing"

// The --cmd value arrives quoted, because the usage line documents it that way
// and the console's tokenizer keeps the pair together without removing it. The
// shell then looked for a command literally named "'id;" — seen in the console
// while screenshotting the feature.
func TestPrivescExploitStripsOneSurroundingQuotePair(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`'id; head -1 /etc/shadow'`, "id; head -1 /etc/shadow"},
		{`"cat /etc/shadow"`, "cat /etc/shadow"},
		{`id`, "id"},
		{`  'id'  `, "id"},
		// NOT stripped: the outer quotes belong to the command itself.
		{`echo "a" && echo "b"`, `echo "a" && echo "b"`},
		{`"a" "b"`, `"a" "b"`},
		{`'`, `'`},
		{``, ``},
	} {
		if got := unquote(tc.in); got != tc.want {
			t.Errorf("unquote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// --cmd takes the whole remainder, because a shell command contains spaces and
// the console's tokenizer splits on them. Measured: `--cmd 'id; head -1
// /etc/shadow'` arrived as four tokens and the engine ran only the last three,
// silently dropping half of what was asked for.
func TestPrivescExploitCmdTakesTheWholeRemainder(t *testing.T) {
	for _, tc := range []struct {
		toks []string
		want string
	}{
		{[]string{"sudo-find", "--cmd", "'id;", "head", "-1", "/etc/shadow'"},
			"id; head -1 /etc/shadow"},
		{[]string{"sudo-find", "--cmd", "id"}, "id"},
		{[]string{"sudo-find", "--cmd=id"}, "id"},
		// A bare tail replaces the default rather than being appended to it.
		{[]string{"suid-bash", "cat", "/etc/shadow"}, "cat /etc/shadow"},
		// No command at all: the default.
		{[]string{"sudo-find"}, "id"},
	} {
		if got := privescCmdForTest(tc.toks); got != tc.want {
			t.Errorf("%v → %q, want %q", tc.toks, got, tc.want)
		}
	}
}

// privescCmdForTest drops the error, which the table above never triggers.
func privescCmdForTest(toks []string) string {
	c, err := privescCmdFromTokens(toks)
	if err != nil {
		return "ERR: " + err.Error()
	}
	return c
}
