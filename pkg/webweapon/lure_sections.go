package webweapon

// Composite sections: groups of blocks that insert as one unit.
//
// WHY. Assembling a page out of atoms is accurate and slow. The shapes an operator
// actually wants — a sign-in card, a gate modal, a header, a file table, a social
// sign-in row — are each three to six blocks that always appear together in the same
// order. Picking "sign-in card" and getting those blocks, already selected and ready to
// edit, is the difference between composing a page and typing one.
//
// A section is NOT a new primitive. It expands into ordinary blocks the moment it is
// inserted, so everything downstream — the editor, the renderer, the escaping, the
// reproducibility — is unchanged, and the operator can take the result apart. That is
// deliberate: a section that stayed a special object would need its own editor, its own
// renderer and its own bugs.
//
// The wording is localised, for the same reason the presets are: a German window over an
// English sign-in card is the mismatch this builder keeps warning about.

// LureSection is a named group of blocks.
type LureSection struct {
	Key    string
	Label  string
	Note   string
	Blocks func(loc Locale, lt LureStrings) []LureBlock
}

var lureSections = []LureSection{
	{
		Key: "signin-card", Label: "Sign-in card",
		Note: "Logo, heading, one line of text and the open-button. The minimum that reads as a login prompt.",
		Blocks: func(loc Locale, lt LureStrings) []LureBlock {
			return []LureBlock{
				{Kind: KindLogo, Size: "md", Align: "center"},
				{Kind: KindHeading, Text: loc.BITBPortalTitle, Size: "md", Align: "center"},
				{Kind: KindText, Text: lt.GateNote, Align: "center"},
				{Kind: KindButton, Text: loc.BITBSignIn, Action: "open"},
			}
		},
	},
	{
		Key: "gate-modal", Label: "Gate modal (break + card)",
		Note: "The section break plus the modal's heading, text and button. Insert after your backdrop content and switch the layout to \"gate\": everything before the break becomes the visible-but-unreachable page, everything after it the modal.",
		Blocks: func(loc Locale, lt LureStrings) []LureBlock {
			return []LureBlock{
				{Kind: KindBreak},
				{Kind: KindHeading, Text: lt.GateTitle, Size: "sm"},
				{Kind: KindText, Text: lt.GateNote},
				{Kind: KindButton, Text: loc.BITBSignIn, Action: "open"},
			}
		},
	},
	{
		Key: "header", Label: "Header bar",
		Note: "A nav bar with brand, links and a trailing line. Rendered as page chrome above the layout container whatever position it holds.",
		Blocks: func(loc Locale, lt LureStrings) []LureBlock {
			return []LureBlock{{Kind: KindNav, Text: "Acme Corp", Items: lt.NavLinks, Sub: ""}}
		},
	},
	{
		Key: "footer-bar", Label: "Footer bar",
		Note: "A full-width chrome footer with two links.",
		Blocks: func(loc Locale, lt LureStrings) []LureBlock {
			return []LureBlock{{Kind: KindFooter, Text: lt.Footer, Variant: "bar",
				Items: []string{"Privacy", "Terms"}}}
		},
	},
	{
		Key: "shared-files", Label: "Shared files + notice",
		Note: "A file table and the warning that the download needs a sign-in. The most-used BITB pretext: a document that is visibly there and needs one more step.",
		Blocks: func(loc Locale, lt LureStrings) []LureBlock {
			return []LureBlock{
				{Kind: KindHeading, Text: lt.ShareTitle, Size: "md"},
				{Kind: KindText, Text: lt.ShareNote},
				{Kind: KindFileList, Items: lt.ShareFiles},
				{Kind: KindNotice, Text: lt.ShareBlocked, Variant: "warn"},
			}
		},
	},
	{
		Key: "social-signin", Label: "Social sign-in row",
		Note: "The circular provider buttons plus a divider. Decorative: they are not links, and the only thing that opens the window is a button with Action=open.",
		Blocks: func(loc Locale, lt LureStrings) []LureBlock {
			return []LureBlock{
				{Kind: KindSocial},
				{Kind: KindDivider},
			}
		},
	},
	{
		Key: "signup-form", Label: "Sign-up form (inert)",
		Note: "Heading, three INERT inputs and the open-button. The inputs capture nothing — no form, no names, no handler; the capture happens in the fake window.",
		Blocks: func(loc Locale, lt LureStrings) []LureBlock {
			return []LureBlock{
				{Kind: KindHeading, Text: lt.SignupTitle, Size: "md"},
				{Kind: KindFields, Items: lt.SignupFields},
				{Kind: KindButton, Text: loc.BITBSignIn, Action: "open"},
			}
		},
	},
	{
		Key: "urgency-notice", Label: "Urgency notice",
		Note: "A warning strip with a deadline. The classic pressure device — and the element a trained recipient is most likely to recognise as a pretext, so it buys compliance at the cost of suspicion.",
		Blocks: func(loc Locale, lt LureStrings) []LureBlock {
			return []LureBlock{{Kind: KindNotice, Text: lt.HRDeadline, Variant: "warn"}}
		},
	},
	{
		Key: "meeting-details", Label: "Meeting details",
		Note: "Heading, text and a two-row detail table for an invite pretext.",
		Blocks: func(loc Locale, lt LureStrings) []LureBlock {
			return []LureBlock{
				{Kind: KindHeading, Text: lt.MeetTitle, Size: "md"},
				{Kind: KindText, Text: lt.MeetNote},
				{Kind: KindFileList, Items: lt.MeetRows},
			}
		},
	},
}

// LureSections describes the sections for the designer.
func LureSections() []ObfuscationInfo {
	out := make([]ObfuscationInfo, 0, len(lureSections))
	for _, s := range lureSections {
		out = append(out, ObfuscationInfo{Key: s.Key, Label: s.Label, Note: s.Note})
	}
	return out
}

// LureSectionBlocks expands a section into ordinary blocks for the requested language.
// An unknown key yields nothing rather than an error: the designer should not be able to
// break a page by asking for a section that was renamed.
func LureSectionBlocks(key string, loc Locale) []LureBlock {
	k := normLower(key)
	for _, s := range lureSections {
		if s.Key == k {
			return s.Blocks(loc, LureTextFor(loc.Code))
		}
	}
	return nil
}
