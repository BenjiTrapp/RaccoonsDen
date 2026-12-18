package teamsc2

import "encoding/json"

// Command is the structured payload carried inside a Teams message span. It is
// JSON-marshalled then AES-256-GCM sealed under the PSK-derived key.
//
// Because a Teams-sourced command never arrives on a mesh stream, there is no
// msg.Source to reply to — and the mesh has no broadcast-to-operators response
// type. So the operator embeds its OWN mesh peer id (OpID) and a correlation id
// (CmdID) in the envelope; the rascal executes Cmd and sends the result back
// over the MESH via SendResponseWithCmdID(OpID, output, CmdID). Responses thus
// stay on the mesh (never on Teams), keeping the mesh the sole response
// transport (blueprint P1).
type Command struct {
	OpID  string `json:"op"`  // operator mesh peer id to return the result to
	CmdID string `json:"id"`  // correlation id (matches the controller cmd queue)
	Cmd   string `json:"cmd"` // the command line to execute
}

// EncodeCommand seals a Command for embedding in a Teams message aria-label.
func EncodeCommand(c Command, psk string) (string, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return Seal(raw, psk)
}

// DecodeCommand opens and parses a payload extracted from a Teams log line. It
// returns ErrNotCommand when the payload does not authenticate under the PSK
// key or is not a well-formed envelope, so the reader can skip it quietly.
func DecodeCommand(payload, psk string) (Command, error) {
	raw, err := Open(payload, psk)
	if err != nil {
		return Command{}, err
	}
	var c Command
	if err := json.Unmarshal(raw, &c); err != nil {
		return Command{}, ErrNotCommand
	}
	if c.Cmd == "" {
		return Command{}, ErrNotCommand
	}
	return c, nil
}
