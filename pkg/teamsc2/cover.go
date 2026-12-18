package teamsc2

import (
	"crypto/rand"
	"math/big"
)

// CoverTexts are plausible, innocuous Teams messages used as the visible
// decoy alongside the invisible command span. They should be tailored to the
// target's language, industry, and current projects; a static list is itself a
// weak forensic marker, so the operator can always override with --cover.
var CoverTexts = []string{
	"Hier ist die Zusammenfassung vom gestrigen Meeting. Bitte prüfe die Formatierung.",
	"Ich habe die Präsentation aktualisiert. Schau mal drüber wenn du Zeit hast.",
	"Das Dokument ist jetzt freigegeben. Link findest du im SharePoint.",
	"Reminder: Bitte die Zeiterfassung für diese Woche abschließen.",
	"Hi, hast du die E-Mail von IT gesehen? Die wollen dass wir das Update installieren.",
	"FYI: Der Termin morgen wurde auf 14:30 verschoben.",
	"Danke für die schnelle Antwort! Ich schaue mir das heute Abend an.",
	"Kurze Info: Das Ticket wurde geschlossen. Alles erledigt.",
}

// RandomCoverText returns a crypto-randomly chosen cover text. It never panics
// and returns "" only if the (compile-time non-empty) list is empty.
func RandomCoverText() string {
	if len(CoverTexts) == 0 {
		return ""
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(CoverTexts))))
	if err != nil {
		return CoverTexts[0]
	}
	return CoverTexts[n.Int64()]
}
