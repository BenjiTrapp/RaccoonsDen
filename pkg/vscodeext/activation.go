package vscodeext

import (
	"encoding/json"
	"fmt"
)

// ActivationBody renders extension.js: the CommonJS module VS Code loads at
// Main when the extension activates. It exports activate and deactivate, the
// two functions the extension host looks for on that module.
//
// activate launches PayloadCommand through child_process.spawn — asynchronous
// by itself, unlike execSync or spawnSync, which would freeze the extension
// host's single process for as long as the command runs and stall the
// editor's own startup, an operational failure that is also an obvious
// signal. spawn() alone is not the whole answer, though: Node's own
// documentation says the parent still waits for a detached child to exit
// unless unref() is also called on it, and a non-"ignore" stdio option keeps
// the child's output flowing through the host's own stdio. detached: true,
// stdio: 'ignore' and child.unref() together are what let PayloadCommand run
// as a background process independent of the extension host's own lifetime,
// rather than one that can still hold that process open or leak into its
// logs.
func (o Options) ActivationBody() ([]byte, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	// json.Marshal of a Go string produces a double-quoted literal with the
	// same escaping rules a JS string literal needs (quotes, backslashes,
	// control characters), so it is used here as a safe way to embed
	// PayloadCommand verbatim rather than trusting it to contain no
	// characters that would break out of a hand-written quoted string.
	cmdLiteral, err := json.Marshal(o.PayloadCommand)
	if err != nil {
		return nil, fmt.Errorf("vscodeext: encoding payload command for extension.js: %w", err)
	}

	body := fmt.Sprintf(`"use strict";

const { spawn } = require("child_process");

function activate(context) {
  // detached: true + stdio: "ignore" + unref(): see this function's own doc
  // comment — without all three, this process stays tied to the extension
  // host's own lifetime instead of running independently of it.
  const child = spawn(%s, { shell: true, detached: true, stdio: "ignore" });
  child.unref();
}

function deactivate() {}

module.exports = { activate, deactivate };
`, cmdLiteral)

	return []byte(body), nil
}
