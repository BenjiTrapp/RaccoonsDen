package icalweapon

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"
)

func baseOpts() Options {
	return Options{
		OrganizerCN:    "IT Service Desk",
		OrganizerEmail: "servicedesk@victimcorp.com",
		TargetCN:       "Alice Example",
		TargetEmail:    "alice@victimcorp.com",
		Summary:        "Mandatory Security Review",
		Description:    "Please join; agenda attached.",
		StartLocal:     "20261015T090000",
		EndLocal:       "20261015T093000",
		TZID:           "Europe/Berlin",
		Priority:       1,
		AllowResponses: true,
	}
}

func TestGenerateCoreStructure(t *testing.T) {
	ics, err := baseOpts().Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	s := string(ics)

	// CRLF line endings everywhere.
	if strings.Contains(strings.ReplaceAll(s, "\r\n", ""), "\n") {
		t.Fatalf("found a bare LF — all lines must be CRLF-terminated")
	}

	for _, want := range []string{
		"BEGIN:VCALENDAR\r\n",
		"METHOD:REQUEST\r\n",
		"PRODID:Microsoft Exchange Server 2019\r\n",
		"VERSION:2.0\r\n",
		"BEGIN:VTIMEZONE\r\n",
		"BEGIN:VEVENT\r\n",
		"ORGANIZER;CN=\"IT Service Desk\":mailto:servicedesk@victimcorp.com\r\n",
		"ATTENDEE;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=\"Alice Example\":mailto:alice@victimcorp.com\r\n",
		"SUMMARY:Mandatory Security Review\r\n",
		"DTSTART;TZID=",
		"STATUS:CONFIRMED\r\n",
		"PRIORITY:1\r\n",
		"X-MICROSOFT-CDO-IMPORTANCE:2\r\n",
		"BEGIN:VALARM\r\n",
		"END:VCALENDAR\r\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("ics missing %q", want)
		}
	}

	// A fresh UID (64 hex chars) must be injected.
	m := regexp.MustCompile(`UID:([0-9A-F]{64})\r\n`).FindStringSubmatch(s)
	if m == nil {
		t.Errorf("no 64-hex UID found")
	}
}

func TestTeamsMeetingBlock(t *testing.T) {
	o := baseOpts()
	o.Provider = ProviderTeams
	o.MeetingURL = "https://teams.microsoft.com/l/meetup-join/XXX"
	ics, err := o.Generate()
	if err != nil {
		t.Fatal(err)
	}
	s := string(ics)
	if !strings.Contains(s, "X-MICROSOFT-SKYPETEAMSMEETINGURL:https://teams.microsoft.com/l/meetup-join/XXX\r\n") {
		t.Errorf("teams join URL not embedded")
	}
	if !strings.Contains(s, "\"OnlineMeetingProvider\":3") {
		t.Errorf("teams online-meeting info not embedded")
	}
}

func TestGMeetMeetingBlock(t *testing.T) {
	o := baseOpts()
	o.Provider = ProviderGMeet
	o.MeetingURL = "https://meet.google.com/abc-defg-hij"
	ics, err := o.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ics), "X-GOOGLE-CONFERENCE:https://meet.google.com/abc-defg-hij\r\n") {
		t.Errorf("gmeet conference URL not embedded")
	}
}

func TestCancelMethod(t *testing.T) {
	o := baseOpts()
	o.IsCancel = true
	o.Sequence = 1
	o.UID = "FIXEDUID"
	ics, err := o.Generate()
	if err != nil {
		t.Fatal(err)
	}
	s := string(ics)
	if !strings.Contains(s, "METHOD:CANCEL\r\n") || !strings.Contains(s, "STATUS:CANCELLED\r\n") {
		t.Errorf("cancel invite not marked CANCEL/CANCELLED")
	}
	if !strings.Contains(s, "SEQUENCE:1\r\n") {
		t.Errorf("sequence not bumped")
	}
	if strings.Contains(s, "BEGIN:VALARM") {
		t.Errorf("cancel should not carry a reminder")
	}
	if strings.Contains(s, "DTSTART;TZID=") {
		t.Errorf("cancel without times should omit the event DTSTART")
	}
}

func TestTextEscaping(t *testing.T) {
	o := baseOpts()
	o.Summary = "Q3; Review, Final\\Draft"
	o.Description = "line1\nline2"
	ics, err := o.Generate()
	if err != nil {
		t.Fatal(err)
	}
	s := string(ics)
	if !strings.Contains(s, `SUMMARY:Q3\; Review\, Final\\Draft`+"\r\n") {
		t.Errorf("summary not iCal-escaped: got %q", s)
	}
	if !strings.Contains(s, `DESCRIPTION:line1\nline2`+"\r\n") {
		t.Errorf("newline not escaped to \\n")
	}
}

func TestResponsesAndForwarding(t *testing.T) {
	o := baseOpts()
	o.AllowResponses = false
	o.DisableForwarding = true
	ics, _ := o.Generate()
	s := string(ics)
	if !strings.Contains(s, "X-MICROSOFT-ISRESPONSEREQUESTED:FALSE\r\n") {
		t.Errorf("allow-responses=false not reflected")
	}
	if !strings.Contains(s, "X-MICROSOFT-DONOTFORWARDMEETING:TRUE\r\n") {
		t.Errorf("disable-forwarding not reflected")
	}
}

func TestValidation(t *testing.T) {
	if _, err := (Options{OrganizerEmail: "x@y", StartLocal: "a", EndLocal: "b"}).Generate(); err == nil {
		t.Errorf("expected error for missing target email")
	}
	if _, err := (Options{TargetEmail: "x@y", StartLocal: "a", EndLocal: "b"}).Generate(); err == nil {
		t.Errorf("expected error for missing organizer email")
	}
	if _, err := (Options{OrganizerEmail: "o@y", TargetEmail: "x@y"}).Generate(); err == nil {
		t.Errorf("expected error for missing start/end on a non-cancel invite")
	}
}

func TestBuildEML(t *testing.T) {
	o := baseOpts()
	o.Provider = ProviderTeams
	o.MeetingURL = "https://teams.microsoft.com/l/x"
	eml, err := o.BuildEML("", "<b>Join us</b>")
	if err != nil {
		t.Fatal(err)
	}
	s := string(eml)
	for _, want := range []string{
		"From: \"IT Service Desk\" <servicedesk@victimcorp.com>\r\n",
		"To: \"Alice Example\" <alice@victimcorp.com>\r\n",
		"Content-Type: multipart/alternative;",
		"text/calendar; method=REQUEST;",
		"text/html;",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("eml missing %q", want)
		}
	}
	// Subject defaults to the summary.
	if !strings.Contains(s, "Subject: Mandatory Security Review\r\n") {
		t.Errorf("subject default not applied")
	}
	// The calendar part must decode back to a valid VCALENDAR.
	if !strings.Contains(s, "BEGIN:VCALENDAR") { // not expected raw (base64), guard below is the real check
	}
	// Pull the last base64 blob and confirm it decodes to the ics.
	assertHasB64Calendar(t, s)
}

func assertHasB64Calendar(t *testing.T, eml string) {
	t.Helper()
	// crude: find a long base64 run and try to decode; at least one must contain VCALENDAR
	re := regexp.MustCompile(`[A-Za-z0-9+/=\r\n]{40,}`)
	for _, blob := range re.FindAllString(eml, -1) {
		clean := strings.NewReplacer("\r", "", "\n", "").Replace(blob)
		dec, err := base64.StdEncoding.DecodeString(clean)
		if err == nil && strings.Contains(string(dec), "BEGIN:VCALENDAR") {
			return
		}
	}
	t.Errorf("no base64 part decoded to a VCALENDAR")
}

func TestUIDUniqueness(t *testing.T) {
	a := genUID()
	b := genUID()
	if a == b {
		t.Errorf("UID generator returned identical values")
	}
	if len(a) != 64 {
		t.Errorf("UID length = %d, want 64", len(a))
	}
}
