package osint

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPhoneSources(t *testing.T) {
	var local, wa PhoneSourceInfo
	for _, s := range PhoneSources(false) {
		switch s.ID {
		case "local":
			local = s
		case "whatsapp-osint":
			wa = s
		}
	}
	if local.ID == "" || local.Keyed || !local.Enabled {
		t.Errorf("local source: %+v", local)
	}
	if !wa.Keyed || wa.Enabled {
		t.Errorf("unkeyed whatsapp source: %+v", wa)
	}
	for _, want := range []string{"$RD_WHATSAPP_KEY", "Settings ▸ Engagement ▸ Recon API keys"} {
		if !strings.Contains(wa.Hint, want) {
			t.Errorf("hint %q does not mention %q", wa.Hint, want)
		}
	}

	for _, s := range PhoneSources(true) {
		if s.ID == "whatsapp-osint" && (!s.Enabled || !s.Keyed || s.Hint != "") {
			t.Errorf("keyed whatsapp source: %+v", s)
		}
		if s.ID == "local" && !s.Enabled {
			t.Errorf("local source disabled: %+v", s)
		}
	}
}

func TestPhoneSourceInfoIsTheHuntChipType(t *testing.T) {
	var p PhoneSourceInfo = HuntSources(false)[0] // compiles only if it is an alias
	b, err := json.Marshal(PhoneSources(true))
	if err != nil || len(b) == 0 || p.ID == "" {
		t.Fatal("chip type mismatch")
	}
}
