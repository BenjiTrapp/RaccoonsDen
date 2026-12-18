package pretext

// The library. Eighteen entries, each one END-TO-END: the story, the beats that
// deliver it, the objections it will actually hit, and what gives it away.
//
// SELECTION RULE. An entry earns its place by being a pattern that is *still*
// worked, not by being clever. That means most of them are boring: a document
// that needs a sign-in, an invoice, a password that expires, somebody from IT on
// the phone. The interesting ones are interesting because of the mechanism
// (clipboard paste, a cloned login, a two-operator call), not the story.
//
// EVERY ENTRY STATES WHO IT DOES NOT WORK ON. That line is in Target on purpose.
// A library of pretexts with no misfit notes reads as a menu of things that
// work, and the commonest real failure is a story aimed at the wrong person —
// an IT pretext at a platform engineer, an invoice at somebody who has never
// seen one.
//
// THE TELLS ARE THE DELIVERABLE. Tells is written from the defender's side
// because the awareness-training writeup is what the customer keeps after the
// engagement closes. An entry whose tells are empty would be claiming the
// pretext is undetectable, which is never true.
func library() []Pretext {
	return []Pretext{
		// ── The recovered playbook ───────────────────────────────────────────
		{
			Key:   "it-callback-remote-access",
			Name:  "IT calls about suspicious activity on your device",
			Story: "Somebody from the internal IT department rings, says the device showed suspicious activity after a blocked phishing mail, and asks to run a short remote security check.",
			Source: "Modelled on a recovered real-world vishing playbook (operator instructions plus a written call script, " +
				"translated from Russian). Reproduced here for adversary emulation because its structure — not its wording — is the tradecraft.",
			Methods:    []string{"phone", "email"},
			Goals:      []string{"remote-access", "info-gather"},
			Payloads:   []string{"remote-access-tool", "link"},
			Levers:     []string{"authority", "familiarity", "fear", "reassurance", "helpfulness"},
			Techniques: []string{"T1566.004", "T1598.004", "T1656", "T1219"},
			Narrative: "The caller opens as somebody the target already knows — first name, department, " +
				"\"how are you doing\" — and then immediately makes them uneasy: suspicious activity was seen on their " +
				"device, did they get a mail with a PDF, did they open it? The answer is almost always no, and that is " +
				"the design: the caller then explains that IT blocked that mail, so the target is relieved and has " +
				"nothing to defend. In the same breath the caller adds that OTHER employees did open it and the network " +
				"is now compromised, which puts the pressure back. The target is told, again, that of course THEY would " +
				"never click something like that — flattery that also implies IT has been watching them all along. The " +
				"security check is then not a request but the obvious next step, and the remote-access tool is presented " +
				"as the routine instrument of it. While the session runs the caller keeps talking, stays audibly busy, " +
				"and relays everything to a second operator who is actually on the keyboard. The call closes by " +
				"converting access into dwell time: \"security updates are installing, leave the machine on for about a " +
				"day until it tells you it is finished\" — and into a second attempt: \"save my number so you can reach " +
				"me directly.\"",
			Target: "Fits non-technical staff in large organisations where IT is a faceless internal service, and best " +
				"where remote support is already normal. Misfires badly on engineers, anyone who has worked a helpdesk, " +
				"and small companies where the whole IT department is two people the target eats lunch with.",
			Tells: []string{
				"The arc itself: a real support call does not alternate between alarming you and calming you. It is flat and boring, because the caller has no need for you to feel anything.",
				"Remote-access software the organisation does not use, installed by the user during the call — and the installer arriving by mail link rather than from a managed software portal (T1219 — see detection/sigma/vishing_callback_remote_access.yml).",
				"\"Leave the computer on for a day until it says the updates finished\" has no counterpart in real patch management. It is a request for unattended dwell time.",
				"\"Save my number\" turns one successful call into a standing channel. A genuine helpdesk points you at the ticket queue, not at a person's mobile.",
				"The caller invites verification (\"look me up in the directory\") but keeps talking — the offer is a trust device, and it collapses if the target actually hangs up and checks.",
				"During the session, a shell: the caller keeps talking precisely because a second operator is on the keyboard, so the session begins with discovery rather than ending in a fix. Note that the PHONE CALL leaves no host artifact at all — everything above the install is a human tell, not a log line.",
			},
			Caution: "This is the one entry in the library that puts a named human on a live phone call with a scripted " +
				"deception. Voice pretexting has to be in the rules of engagement IN WRITING, with the client contact who " +
				"will field the escalation named before the first call. The card cannot verify any of that and does not try.",
			Flow: []Phase{
				{
					Key: "intro", Label: "Introduce yourself as somebody they know",
					Say: "Hi {first_name}, it is {caller_name} from IT — have you got two minutes? " +
						"How is the {recent_thing} going?",
					Lever: "familiarity", Arc: 0,
					Why: "Confidence and a first name do the work a badge would. The small-talk question is not " +
						"politeness — it asserts that the caller already knows this person, which is the claim the " +
						"whole call rests on.",
				},
				{
					Key: "alarm", Label: "Name the problem on THEIR device",
					Say: "We have picked up some unusual activity on your machine. Did you get a mail with a PDF " +
						"attached in the last few days — and did you open it?",
					Lever: "fear", Arc: 3,
					Why: "Specific, personal and unverifiable. The question is a trap with only one comfortable " +
						"answer, and it moves the target from listening to answering.",
				},
				{
					Key: "absolve", Label: "Take the blame away",
					Say: "That is what I expected — we blocked that mail before it reached you. You have not done " +
						"anything wrong.",
					Lever: "reassurance", Arc: -3,
					Why: "The first sign change. A target who fears being in trouble defends themselves; a target " +
						"who has been cleared cooperates. This is also the moment the caller demonstrates knowledge " +
						"they could not have, which is read as proof rather than as a claim.",
				},
				{
					Key: "widen", Label: "Put the threat back, but elsewhere",
					Say: "The problem is that a few other people did open it, so we are treating the network as " +
						"compromised. You are not the issue — I just have to clear your machine like everyone else's.",
					Lever: "social-proof", Arc: 2,
					Why: "Restores urgency without re-accusing the target. It also makes the request routine: if " +
						"everyone is being checked, refusing is the odd behaviour.",
				},
				{
					Key: "access", Label: "Ask for the session as the obvious next step",
					Say: "I will send you the link for the support session now — it takes a few minutes. Once you are " +
						"connected, leave the mouse alone so the check does not get interrupted.",
					Lever: "authority", Arc: 1,
					Why: "Phrased as a procedure, not a request, and it is the only sentence in the call that " +
						"actually matters. \"Do not touch anything\" is operational: it stops the target watching " +
						"what is happening on their own screen.",
				},
				{
					Key: "occupy", Label: "Stay audibly busy while the keyboard operator works",
					Say:   "Right, I can see the agent now… give me a moment, I am going through the quarantine log.",
					Lever: "commitment", Arc: 0,
					Why: "Silence makes a target look at their screen. The caller's job in this phase is to fill it " +
						"while relaying to the operator on the keyboard — and to listen for the target getting " +
						"nervous, which is information the other operator needs within seconds.",
				},
				{
					Key: "dwell", Label: "Convert the session into dwell time and a second call",
					Say: "All clear — I have pushed the security updates. Carry on working as normal, but leave the " +
						"machine switched on for about a day until it tells you they finished installing. " +
						"Save my number, then you can come straight to me next time.",
					Lever: "helpfulness", Arc: -2,
					Why: "Two outcomes in one friendly closing line: the host stays up and un-rebooted, and the " +
						"operator becomes a known contact the target will trust on the next call. The warm ending " +
						"also makes the target less likely to mention the call to anyone.",
				},
			},
			Objections: []Objection{
				{
					Says:    "I am not comfortable with somebody remoting into my machine.",
					Counter: "That is a completely reasonable reaction — it is the tool we use for exactly this check, and I will tell you what I am doing as I go.",
					Risk:    "Accepting the hesitation is what keeps the call alive, but it also hands the target control of the pace. If they slow down enough to think, the next question is usually the ticket number.",
				},
				{
					Says:    "How do I know you actually work here?",
					Counter: "Look me up in the staff directory while we are talking — {caller_name}, IT. I can also mail you from my work address.",
					Risk:    "This only works while they stay on the line. A target who hangs up to verify is lost, and in an organisation with a real directory the name has to resolve — which means the pretext needs a borrowed identity, and that is a decision with its own consequences for the engagement.",
				},
				{
					Says:    "Can you raise a ticket and I will call the helpdesk back?",
					Counter: "There is a ticket — I am working from it. If you would rather ring the helpdesk, do, but the queue is long today and I would like to clear your machine before the end of the shift.",
					Risk:    "Near-terminal. A target who insists on calling back through a published number will reach a helpdesk with no such ticket, which ends the pretext and starts the incident. Burning the phone number is the cost.",
				},
			},
			Roles: []Role{
				{Name: "Caller", Does: "Owns the conversation and nothing else. Keeps the target talking, calm and away from their own screen, and reports mood changes immediately.", Channel: "phone to the target"},
				{Name: "Hands on keyboard", Does: "Works inside the remote session. Never speaks to the target, so the voice never goes quiet mid-action.", Channel: "remote-access session"},
				{Name: "Both", Does: "Share a live side channel for timing: what to say next, when to stall, when to end the call.", Channel: "operator chat (this console's Chat, or any out-of-band group chat)"},
			},
			Tooling: []string{"spearphish", "clickfix"},
		},

		// ── Credential harvesting over email ────────────────────────────────
		{
			Key:        "shared-document-signin",
			Name:       "A document was shared with you",
			Story:      "A colleague or an outside party has shared a file, and the preview asks for a sign-in before it opens.",
			Methods:    []string{"email", "chat"},
			Goals:      []string{"cred-harvest", "mfa-bypass"},
			Payloads:   []string{"link", "cloned-login", "bitb-window"},
			Levers:     []string{"curiosity", "familiarity", "commitment"},
			Techniques: []string{"T1566.002", "T1204.001", "T1056.003", "T1583.001"},
			Narrative: "The mail imitates a share notification: a file name, who shared it, a single button. The " +
				"landing page shows a document shell the target can see but not read, with a sign-in as the only way " +
				"forward. The strength is that the sign-in is not the point of the page — it is an obstacle between the " +
				"target and something they came for, which is a very different psychological position from being asked " +
				"to log in out of nowhere.",
			Target: "Works almost anywhere documents are shared by link, and especially on people who receive external " +
				"shares routinely — finance, procurement, legal, assistants. Weak against anyone whose password manager " +
				"is their habit rather than their fallback: its silence on the wrong domain is the tell.",
			Tells: []string{
				"The sign-in domain is not the identity provider's, however good the page looks. A cloned login is a DOM snapshot — the address is the only thing it cannot fake.",
				"A password manager that does not offer to fill. Users read this as the manager being broken; it is the manager being right.",
				"Share notifications for files nobody mentioned, from senders outside the tenant, on a domain registered in the last few weeks (T1583.001).",
				"A fake browser window drawn inside the page: real OS chrome cannot be scrolled out of the viewport, and the window never leaves the tab.",
			},
			Flow: []Phase{
				{Key: "notify", Label: "The share notification", Say: "{sender_name} shared \"{file_name}\" with you.", Lever: "curiosity", Arc: 0,
					Why: "A share notice is a non-event in most inboxes, which is exactly why it survives. Nothing is being asked for yet."},
				{Key: "gate", Label: "The gated preview", Say: "Sign in to view this document.", Lever: "commitment", Arc: 1,
					Why: "The target is already in motion. The sign-in reads as friction, not as a request — the strongest position a credential page can be in."},
				{Key: "second", Label: "The second attempt", Say: "That password was not recognised. Please try again.", Lever: "commitment", Arc: 1,
					Why: "A first entry is as likely to be a typo as anything else, and this is the only post-capture behaviour that produces a second, cleaner sample."},
				{Key: "land", Label: "Let them arrive somewhere real", Say: "(redirect to the genuine portal)", Lever: "reassurance", Arc: -2,
					Why: "The target has to end up somewhere that makes sense, or they report the mail. A redirect to the real site turns a failure into a shrug."},
			},
			Tooling: []string{"bitb", "loginclone", "hook"},
		},
		{
			Key:        "password-expiry-selfservice",
			Name:       "Your password expires today",
			Story:      "An automated-looking notice says the account password expires in hours and offers a self-service page to change it.",
			Methods:    []string{"email", "sms"},
			Goals:      []string{"cred-harvest"},
			Payloads:   []string{"link", "cloned-login"},
			Levers:     []string{"urgency", "authority"},
			Techniques: []string{"T1566.002", "T1056.003", "T1585.002"},
			Narrative: "The oldest shape in the deck and still the one that converts, because the consequence is " +
				"immediate and personal: locked out tomorrow morning. It asks for the CURRENT password as well as a new " +
				"one, which users accept without comment because every real password-change form does the same. That is " +
				"the whole trick — it is the one form where handing over a working credential is the expected behaviour.",
			Target: "Fits organisations that still rotate passwords on a schedule, where the mail is a familiar annoyance. " +
				"Pointless where sign-in is passwordless or the policy abolished expiry — and there the mail is itself the " +
				"alarm, because nobody has seen one in years.",
			Tells: []string{
				"Any expiry notice at all, in a tenant that no longer expires passwords. The absence of a real version makes the fake one loud.",
				"A deadline measured in hours. Real rotation notices warn for days or weeks, because the helpdesk cannot absorb a same-day stampede.",
				"The change form is not on the identity provider's domain, and it asks for the current password outside a session.",
				"Sender infrastructure established recently and used for nothing else (T1585.002).",
			},
			Flow: []Phase{
				{Key: "notice", Label: "The deadline", Say: "Your password for {account} expires in 4 hours. After that you will not be able to sign in.", Lever: "urgency", Arc: 3,
					Why: "Consequence first. The mail has one job and does not dilute it."},
				{Key: "ease", Label: "Make it a two-minute job", Say: "Changing it takes a moment — use the self-service page below.", Lever: "helpfulness", Arc: -1,
					Why: "The pressure has to be matched by an easy exit, or the target defers it to tomorrow. Which is also the honest reason this pretext fails on busy people."},
				{Key: "harvest", Label: "The change form", Say: "Current password · New password · Confirm new password", Lever: "authority", Arc: 0,
					Why: "The only form where surrendering the working credential looks like compliance rather than a mistake."},
			},
			Tooling: []string{"loginclone", "bitb"},
		},

		// ── Clipboard execution ─────────────────────────────────────────────
		{
			Key:        "endpoint-agent-repair",
			Name:       "Your endpoint agent stopped reporting",
			Story:      "The security team says the device's management agent has gone silent and gives a short command to paste into the Run dialog to re-register it.",
			Methods:    []string{"email", "chat", "phone"},
			Goals:      []string{"remote-access", "malware"},
			Payloads:   []string{"clipboard-paste", "link"},
			Levers:     []string{"authority", "urgency", "helpfulness"},
			Techniques: []string{"T1566.002", "T1204.004", "T1059.001", "T1656"},
			Narrative: "A page in the organisation's visual language says the endpoint agent on this device stopped " +
				"checking in, and offers a self-repair: copy this, press Win+R, paste, Enter. The victim executes it " +
				"themselves, which is why it walks past controls built around downloads and attachments — nothing " +
				"crosses the perimeter as a file. The pretext is load-bearing here in an unusual way: the target has to " +
				"believe that a security tool would ask them to do this, so the story has to come from a team with " +
				"standing to give instructions.",
			Target: "Fits staff on managed laptops who have seen agent prompts before and have local admin or a shell. " +
				"Useless against anyone whose Run dialog is blocked by policy, and transparent to developers, for whom " +
				"an unexplained one-liner is an invitation to read it.",
			Tells: []string{
				"No legitimate remediation is delivered by clipboard. Real agent repair is a push from the management platform, not a paste by the user.",
				"Instructions that name keys in the wrong language for the installed Windows. A German machine labels the key Strg, not Ctrl — the mismatch is the detection, and it is also why this entry's wording has to be localised.",
				"RunMRU gaining an entry that starts a shell, immediately followed by a network connection from that shell (T1204.004 — see detection/sigma/clickfix_clipboard_run.yml).",
				"A page that tells the user to bypass the thing that would have stopped it (\"your browser may warn you — that is expected\").",
			},
			Flow: []Phase{
				{Key: "flag", Label: "State the device problem", Say: "This device has not reported to endpoint protection for 3 days.", Lever: "authority", Arc: 2,
					Why: "A machine fault, not a user fault — no defensiveness to work around, and it explains why the target was contacted specifically."},
				{Key: "ownership", Label: "Make it their job to fix", Say: "You can re-register it yourself in under a minute. IT only needs to get involved if this does not work.", Lever: "helpfulness", Arc: -1,
					Why: "Offering self-service is what removes the obvious safe action, which is to let IT handle it."},
				{Key: "paste", Label: "The three steps", Say: "1. Copy the command  2. Press Win+R  3. Paste and press Enter", Lever: "commitment", Arc: 1,
					Why: "Numbered, trivial, and the only part of the page the target has to understand. Everything else is decoration."},
				{Key: "confirm", Label: "Confirm success", Say: "Registration complete — no further action needed.", Lever: "reassurance", Arc: -2,
					Why: "Execution with no visible result reads as failure and gets reported. The page has to close the loop."},
			},
			Tooling: []string{"clickfix", "raccdrop"},
		},

		// ── Multi-factor ────────────────────────────────────────────────────
		{
			Key:        "mfa-prompt-cleanup-call",
			Name:       "Approve the prompt so we can stop the alerts",
			Story:      "While sign-in prompts are arriving on the target's phone, somebody from IT rings to say they are testing a fix and asks them to approve the next one.",
			Methods:    []string{"phone", "chat"},
			Goals:      []string{"mfa-bypass"},
			Payloads:   []string{"none"},
			Levers:     []string{"authority", "urgency", "helpfulness"},
			Techniques: []string{"T1621", "T1566.004", "T1656"},
			Narrative: "Push notifications are driven at the account until the target is annoyed rather than suspicious, " +
				"and the call arrives in the middle of it. The caller does not ask for a password or a code — they ask " +
				"the target to do the thing that will make the nuisance stop, which is the one request that is both " +
				"plausible and sufficient. Where number matching is enforced the same call is used to read the digits " +
				"aloud instead, framed as confirming the test reached the right device.",
			Target: "Fits users with push-approval MFA who have been getting spurious prompts anyway. Dead against " +
				"FIDO2 or passkeys, where there is nothing to approve, and weak where the authenticator shows the " +
				"requesting location next to the prompt.",
			Tells: []string{
				"A burst of failed or unanswered MFA requests for one account, then an approval (T1621). The burst is the signature; the approval is the outcome.",
				"Nobody from IT needs you to approve a sign-in. There is no support procedure in which that is a step.",
				"Approval from a device in one place for a sign-in attempted from another — the comparison the authenticator can make and the user usually will not.",
				"A phone call that arrives within minutes of the first prompt. The correlation is the whole pretext and it is visible in two logs.",
			},
			Caution: "The prompts reach a real person's real phone before any conversation happens, so this is one of the " +
				"few pretexts whose dry run is already an impact. Agree the account and the window with the client first.",
			Flow: []Phase{
				{Key: "explain", Label: "Explain the noise they are already seeing", Say: "You will have seen some sign-in prompts coming through — that is us, we are migrating the authentication back end today.", Lever: "authority", Arc: 1,
					Why: "The target has independent evidence that something is happening. The caller is not introducing a problem, they are explaining one, which is a far stronger opening."},
				{Key: "ask", Label: "Ask for the one action that ends it", Say: "The next one should be the last. If you approve it, the prompts stop.", Lever: "helpfulness", Arc: -1,
					Why: "Relief, not compliance. The target is not being asked to help the caller — they are being offered a way to make their own phone shut up."},
				{Key: "numbers", Label: "If number matching is on", Say: "It will show two digits — read them out so I can confirm the test hit your device and not somebody else's.", Lever: "authority", Arc: 0,
					Why: "Number matching turns a silent approval into a spoken one, so the pretext has to supply a reason for the target to say the digits. \"Confirming it reached you\" is that reason."},
				{Key: "thanks", Label: "Close warmly and leave", Say: "That is it, you are done — sorry about the noise.", Lever: "reassurance", Arc: -2,
					Why: "A short call that ends with an apology is a call nobody mentions to anybody."},
			},
			Objections: []Objection{
				{Says: "I was told never to approve a prompt I did not start.", Counter: "That is exactly right, and normally I would not ask. This is a scheduled migration — if you would rather not, I will put you on the manual list and you will get a mail instead.",
					Risk: "Conceding gracefully protects the pretext for a second attempt, but the target has now articulated the rule out loud, which usually means they will not break it today."},
				{Says: "Which prompt? I have had six.", Counter: "All of them are the migration retrying. Approve whichever one is on screen now.",
					Risk: "Six prompts is well past annoyance and into suspicion, and the answer does not stand up: a migration that retries six times is a broken migration. Starting the call earlier in the burst is the fix."},
			},
			Tooling: []string{},
		},

		// ── Helpdesk, the other direction ───────────────────────────────────
		{
			Key:        "helpdesk-enrolment-reset",
			Name:       "Employee asks the helpdesk to re-enrol their authenticator",
			Story:      "The operator calls the service desk AS an employee — new phone, lost authenticator, needs the MFA enrolment reset so they can get to a deadline.",
			Methods:    []string{"phone"},
			Goals:      []string{"mfa-bypass", "cred-harvest"},
			Payloads:   []string{"none"},
			Levers:     []string{"urgency", "helpfulness", "social-proof"},
			Techniques: []string{"T1656", "T1598.004", "T1621"},
			Narrative: "This one runs the opposite way from everything else here: the target is not an employee, it is " +
				"the support function, and the lever is its own service culture. A helpdesk is measured on resolution " +
				"time and is staffed to be helpful to people who are stuck. The operator supplies exactly the " +
				"verification the desk is likely to ask for — employee number, manager's name, cost centre, the kind of " +
				"detail recon makes cheap — and supplies it before being asked, because a caller who volunteers " +
				"identifiers reads as genuine. The deadline is the pressure, and it is always somebody else's: a " +
				"customer call, a board pack, a payroll cut-off.",
			Target: "Fits large outsourced or follow-the-sun desks where nobody recognises voices and the knowledge " +
				"base is the procedure. Fails where enrolment resets require a video call, a manager's approval out of " +
				"band, or an in-person check — which is the entire mitigation.",
			Tells: []string{
				"An enrolment reset requested by phone with no out-of-band confirmation to the employee's known device or their manager.",
				"A caller who produces identifiers fluently and unprompted. Genuine locked-out users are flustered and vague.",
				"Reset followed within minutes by enrolment of a new authenticator from an unfamiliar device or network (T1621), then a sign-in that skips the usual location.",
				"Pressure sourced from a third party the agent cannot see, which is what makes it un-checkable and therefore effective.",
			},
			Caution: "The target here is a support agent doing their job, and a successful run will be read internally as " +
				"their individual failure. Say in the report that the procedure allowed it — that is the finding. " +
				"Impersonating a named employee also needs that employee covered by the engagement's authorisation.",
			Flow: []Phase{
				{Key: "open", Label: "Open as a stuck colleague", Say: "Hi, I hope you can help — I have got a new phone and the authenticator did not come across. I cannot get in.", Lever: "helpfulness", Arc: 1,
					Why: "A problem the desk solves several times a day. Nothing unusual is being requested yet, which is how the call gets past the first instinct."},
				{Key: "verify", Label: "Volunteer the identifiers before they are asked for", Say: "It is {employee_name}, employee number {id}, I report to {manager}, cost centre {cc}.", Lever: "social-proof", Arc: 0,
					Why: "Offering verification unprompted inverts the check: the agent moves from establishing identity to confirming details they have already been given."},
				{Key: "deadline", Label: "Add pressure that belongs to someone else", Say: "I am supposed to be on a call with {customer} in twenty minutes and the deck is in SharePoint.", Lever: "urgency", Arc: 2,
					Why: "The deadline has to be external, so the agent cannot assess it and cannot be the one who causes it to be missed."},
				{Key: "ask", Label: "Ask for the reset as routine", Say: "Can you clear the enrolment so I can register this phone?", Lever: "authority", Arc: 1,
					Why: "Named as the procedure it is. Asking for \"the reset\" rather than \"access\" keeps the request inside the agent's script."},
				{Key: "exit", Label: "Thank them specifically and get off", Say: "That is brilliant, thank you — I will stop bothering you and go and find that deck.", Lever: "reassurance", Arc: -2,
					Why: "A grateful, specific close reduces the chance the agent revisits the call, and gives them a reason to feel the interaction went well."},
			},
			Objections: []Objection{
				{Says: "I have to confirm this with your manager before I can reset enrolment.", Counter: "Of course — {manager} is in the leadership offsite until Thursday, is there anyone else on the approval list?",
					Risk: "This is the control working. Pushing harder is how a call becomes an incident; the useful outcome is to note that the desk held the line and report it as a strength."},
				{Says: "Can you call back from the number we have on file?", Counter: "That is the phone that died — that is the whole problem.",
					Risk: "Neat, and it is also the answer a real attacker gives, so a trained desk treats \"the registered device is unavailable\" as the trigger for escalation rather than for sympathy."},
			},
			Roles: []Role{
				{Name: "Caller", Does: "Is the employee. Owns the identifiers and the deadline, and never improvises a detail that recon did not confirm.", Channel: "phone to the service desk"},
				{Name: "Support", Does: "Holds the recon sheet — org chart, employee numbers, current projects — and feeds answers in real time for anything the desk asks that was not anticipated.", Channel: "operator chat"},
			},
			Tooling: []string{},
		},

		// ── Money ───────────────────────────────────────────────────────────
		{
			Key:        "supplier-portal-remittance",
			Name:       "Supplier portal: confirm your remittance details",
			Story:      "A supplier contact is asked to sign in to the buyer's procurement portal to confirm bank details before an invoice run.",
			Methods:    []string{"email"},
			Goals:      []string{"cred-harvest", "payment-fraud"},
			Payloads:   []string{"link", "cloned-login"},
			Levers:     []string{"authority", "greed", "urgency"},
			Techniques: []string{"T1566.002", "T1056.003", "T1586.002", "T1583.001"},
			Narrative: "Aimed OUTWARD, at a supplier rather than at the client's own staff, which is what makes it " +
				"strong: the recipient is a different company with a standing reason to log in to a buyer's portal, and " +
				"they have none of the target organisation's security training. Money is both the lure and the " +
				"deadline — confirm the details or the payment misses the run. Delivered from a compromised mailbox " +
				"inside a genuine thread it becomes very hard to argue with, because the context is real.",
			Target: "Fits accounts-receivable and sales contacts at suppliers, especially smaller ones where portal " +
				"logins are a nuisance somebody handles between other jobs. Weak at suppliers large enough to have a " +
				"procurement team that knows which portals exist.",
			Tells: []string{
				"Any bank-detail change arriving by mail or portal rather than through the agreed verification path. The control is a callback to a known number, and it is the only one that works.",
				"A portal domain that is adjacent to the buyer's rather than theirs — the recipient has nothing memorised to compare it to, which is exactly why they were chosen (T1583.001).",
				"A payment-run deadline that leaves no time for the verification step. The time pressure IS the attack on the control.",
				"A genuine thread that suddenly contains a link, from a sender whose mailbox has started behaving differently (T1586.002).",
			},
			Caution: "The recipient works for a third party that is not your client and has not agreed to anything. " +
				"Supplier-facing pretexts need explicit authorisation naming them, or they are not in scope.",
			Flow: []Phase{
				{Key: "context", Label: "Land inside something real", Say: "Re: PO {po_number} — ahead of Friday's payment run", Lever: "familiarity", Arc: 0,
					Why: "A reference the recipient can verify in their own records does more for credibility than any amount of branding."},
				{Key: "ask", Label: "The administrative request", Say: "Our finance system flagged the remittance details on your account. Please confirm them in the supplier portal.", Lever: "authority", Arc: 1,
					Why: "Dull, procedural and routed through the system rather than a person, so there is nobody to question."},
				{Key: "deadline", Label: "The cost of not doing it", Say: "Anything unconfirmed by Thursday 17:00 rolls to the next run at the end of the month.", Lever: "greed", Arc: 2,
					Why: "Not a threat — an inconvenience with a number attached. That is enough, and it is why this pretext does not need to be aggressive."},
				{Key: "signin", Label: "The portal sign-in", Say: "Sign in with your supplier account to review the details.", Lever: "commitment", Arc: 0,
					Why: "By this point the sign-in is a step in a task the recipient has accepted, which is the only position a credential page is ever strong in."},
				{Key: "receipt", Label: "Give them a receipt", Say: "Details confirmed. No further action is needed before the payment run.", Lever: "reassurance", Arc: -2,
					Why: "A supplier whose portal visit ends in nothing rings the buyer's finance team within the day. The confirmation is what stops the phone call that ends the operation."},
			},
			Tooling: []string{"loginclone", "bitb", "spearphish"},
		},
		{
			Key:        "expenses-rejected-attachment",
			Name:       "Your expense claim was rejected",
			Story:      "A finance notification says last month's expense claim was partly rejected and attaches the breakdown.",
			Methods:    []string{"email"},
			Goals:      []string{"malware"},
			Payloads:   []string{"xlsx", "docx", "html-smuggling"},
			Levers:     []string{"greed", "curiosity", "urgency"},
			Techniques: []string{"T1566.001", "T1204.002", "T1027.006"},
			Narrative: "Money the target is personally owed, and a document that explains what happened to it. The " +
				"attachment is opened because the mail deliberately does NOT say which line was rejected — the only way " +
				"to find out is to look. Nothing is being asked for, which is what gets it past the reflex that " +
				"catches requests.",
			Target: "Fits anyone who claims expenses, and best in organisations where finance mail is already opaque " +
				"and unloved. Pointless for staff who do not file claims — and a claim referenced for a month they did " +
				"not travel is an immediate miss.",
			Tells: []string{
				"A finance notification that attaches a document instead of linking into the expense system, which is where every real one lives.",
				"An office document arriving from outside the tenant and asking to enable content. Macro-bearing finance attachments are a solved problem that keeps coming back.",
				"HTML that assembles its own download in the browser, so nothing executable crossed the perimeter (T1027.006 — see detection/sigma/raccdrop_html_smuggling.yml).",
				"No claim reference, no amount, no line item. A real rejection states what was rejected; this one cannot, because it does not know.",
			},
			Flow: []Phase{
				{Key: "subject", Label: "The subject line does the work", Say: "Expense claim {month}: partially rejected", Lever: "greed", Arc: 2,
					Why: "Personal, financial, and unfinished. This is the only part of the mail most targets read before clicking."},
				{Key: "withhold", Label: "Withhold the detail", Say: "One or more items could not be approved. The breakdown is attached.", Lever: "curiosity", Arc: 1,
					Why: "Vagueness is the mechanism, not sloppiness: the attachment is the only route to an answer the target actively wants."},
				{Key: "deadline", Label: "A soft deadline", Say: "Corrections for this period close at the end of the week.", Lever: "urgency", Arc: 1,
					Why: "Enough to make it a today job rather than a later job. Pushing harder makes a routine finance mail strange."},
				{Key: "plausible", Label: "The document has to be a breakdown", Say: "(a claim table with one line marked \"query — receipt missing\")", Lever: "reassurance", Arc: -1,
					Why: "The target opened it to find out which line failed. A document that answers nothing is the moment they forward the mail to finance and ask, which is how the campaign is discovered."},
			},
			Tooling: []string{"excelcoon", "raccdrop", "spearphish"},
		},

		// ── Authority and consequence ───────────────────────────────────────
		{
			Key:        "legal-hold-notice",
			Name:       "Legal hold notice — preserve these documents",
			Story:      "A legal or compliance notice instructs the recipient to review a preservation order and acknowledge it.",
			Methods:    []string{"email"},
			Goals:      []string{"cred-harvest", "info-gather"},
			Payloads:   []string{"pdf", "link", "cloned-login"},
			Levers:     []string{"authority", "fear", "commitment"},
			Techniques: []string{"T1566.002", "T1598.002", "T1656"},
			Narrative: "Legal process is the one category of internal mail most employees have never seen, will not " +
				"question, and are frightened of handling wrongly. The notice does not ask for anything unusual — it " +
				"asks to be read and acknowledged, which is precisely what a real one does. The acknowledgement is the " +
				"sign-in. Effective on senior staff in a way few pretexts are, because they are the ones who plausibly " +
				"receive these.",
			Target: "Fits managers, finance, HR and anyone touching a dispute. Misfires on staff with no reason to be " +
				"in scope of any matter, and in organisations where legal always arrives through a named in-house " +
				"lawyer the recipient knows.",
			Tells: []string{
				"A preservation notice that arrives cold, from outside, without the in-house counsel who would normally own it being anywhere in the thread.",
				"An acknowledgement step that requires a sign-in on a domain that is not the organisation's. Real acknowledgements are a reply or a click inside the eDiscovery platform.",
				"Fear used to suppress verification: \"do not discuss this matter with colleagues\" is the sentence that isolates the target, and it is the strongest single indicator in the mail.",
				"Reference numbers and matter names that look authoritative and resolve to nothing internally (T1598.002 — the reply itself leaks who is involved).",
			},
			Flow: []Phase{
				{Key: "authority", Label: "Establish standing", Say: "Notice of legal hold — matter {matter_ref}. Issued by {firm} on behalf of {company}.", Lever: "authority", Arc: 2,
					Why: "Unfamiliar formality is the asset. The recipient has no template to compare it against, so the format itself is the credential."},
				{Key: "obligation", Label: "Make it their duty", Say: "You have been identified as a custodian. You are required to preserve the materials listed and to acknowledge receipt.", Lever: "fear", Arc: 3,
					Why: "Being named a custodian makes non-compliance a personal exposure. That is the pressure, and it is why this pretext does not need a deadline in hours."},
				{Key: "isolate", Label: "Discourage checking", Say: "Please do not discuss this matter with colleagues while the hold is in force.", Lever: "commitment", Arc: 1,
					Why: "The operationally decisive line: it suppresses the single behaviour that kills this pretext, which is the target asking somebody."},
				{Key: "ack", Label: "The acknowledgement", Say: "Acknowledge receipt via the secure portal below.", Lever: "authority", Arc: 0,
					Why: "A sign-in presented as a formality, at the point where the target most wants to be seen to have complied promptly."},
				{Key: "recorded", Label: "Record the acknowledgement", Say: "Your acknowledgement has been recorded against matter {matter_ref}.", Lever: "reassurance", Arc: -1,
					Why: "A custodian who complies and gets no confirmation chases it — with in-house counsel, who has never heard of the matter. The receipt closes the loop the fear opened."},
			},
			Tooling: []string{"loginclone", "spearphish"},
		},
		{
			Key:        "hr-policy-acknowledgement",
			Name:       "Updated policy — acknowledgement required",
			Story:      "HR circulates a revised policy on a sensitive subject and requires every employee to read and sign it.",
			Methods:    []string{"email"},
			Goals:      []string{"cred-harvest", "malware"},
			Payloads:   []string{"docx", "pdf", "link", "cloned-login"},
			Levers:     []string{"authority", "curiosity", "commitment"},
			Techniques: []string{"T1566.001", "T1566.002", "T1204.002"},
			Narrative: "Mandatory, organisation-wide, and about a subject nobody wants to be seen ignoring — " +
				"harassment, whistleblowing, conduct, redundancy process. Compliance is not optional, so the target is " +
				"not weighing whether to act; and the subject matter means they open it carefully rather than " +
				"sceptically. The signature step is the credential page or the document is the payload.",
			Target: "Works on practically everyone with an employment contract, which is its main attraction. Weakest " +
				"where policy acknowledgement is handled entirely inside a known HR platform that mails nothing but a " +
				"bare notification.",
			Tells: []string{
				"A policy document attached to the mail rather than published in the HR system of record, where every real policy lives.",
				"An organisation-wide HR mail from an address that is not HR's, or from outside the tenant entirely.",
				"The signature step leaving the tenant. Acknowledgements belong inside the platform that tracks them.",
				"A subject chosen to make scrutiny feel inappropriate. That is the mechanism, and naming it is most of the awareness-training value.",
			},
			Flow: []Phase{
				{Key: "announce", Label: "Mandatory and for everyone", Say: "Updated {policy_name} — effective {date}. All staff must confirm they have read it.", Lever: "authority", Arc: 1,
					Why: "Universal obligation removes the question \"why me\", which is the question that kills targeted mail."},
				{Key: "subject", Label: "Pick a subject nobody ignores", Say: "The revision follows a review of reported incidents.", Lever: "curiosity", Arc: 1,
					Why: "Makes the document worth reading rather than filing, and discourages the target from treating it as spam."},
				{Key: "sign", Label: "The acknowledgement", Say: "Sign in to confirm your acknowledgement by {date}.", Lever: "commitment", Arc: 0,
					Why: "Confirmation is the expected final step of exactly this kind of mail, so the sign-in raises nothing."},
				{Key: "recorded", Label: "Confirm it counted", Say: "Thank you — your acknowledgement has been recorded.", Lever: "reassurance", Arc: -1,
					Why: "Mandatory training is chased, so a target who is not sure it registered will go and ask HR. The receipt is what keeps them from asking."},
			},
			Tooling: []string{"spearphish", "loginclone", "excelcoon"},
		},

		// ── Meetings and calendars ──────────────────────────────────────────
		{
			Key:        "calendar-invite-prep-pack",
			Name:       "Meeting invite with a prep pack",
			Story:      "A calendar invite appears for a meeting the target half-expects, with a document to read beforehand.",
			Methods:    []string{"email"},
			Goals:      []string{"malware", "cred-harvest"},
			Payloads:   []string{"ics", "link", "docx"},
			Levers:     []string{"authority", "familiarity", "urgency"},
			Techniques: []string{"T1566.001", "T1566.002", "T1534"},
			Narrative: "An invite is not read like a mail. Auto-processing puts it straight in the calendar, where it " +
				"inherits the trust of everything around it, and the target's first encounter with it is a reminder " +
				"fifteen minutes before. The prep document is then opened under time pressure the attacker did not have " +
				"to manufacture — it comes from the meeting. Strongest sent from a mailbox already inside the " +
				"organisation, where the organiser is somebody the target would not question.",
			Target: "Fits anyone whose calendar fills from other people, especially managers and assistants. Weak on " +
				"targets whose tenant blocks external auto-processing, and on anyone who declines meetings with no " +
				"agenda on principle.",
			Tells: []string{
				"Invites that create calendar entries from senders outside the tenant. The auto-processing setting is the control and it is a tenant-level decision.",
				"An organiser who exists but did not send it, which is only distinguishable in the message headers — not in the calendar entry (T1534 when sent from a compromised internal mailbox).",
				"A prep pack attached to the invite rather than linked in the organisation's document platform.",
				"A reminder for a meeting nobody mentioned. The calendar's own familiarity is doing the work and that is the thing to teach.",
			},
			Flow: []Phase{
				{Key: "place", Label: "Get into the calendar", Say: "{meeting_title} — {date} {time}, {organiser}", Lever: "familiarity", Arc: -1,
					Why: "The invite's job is to be present, not persuasive. Arriving silently in the calendar is itself the reassurance: it inherits the trust of every genuine entry around it, and the target's first encounter with it is a reminder rather than a message."},
				{Key: "agenda", Label: "Give it a reason to exist", Say: "Short session to walk through {topic} before it goes to {audience}.", Lever: "authority", Arc: 1,
					Why: "A plausible agenda is what stops the target declining, and names a stakeholder who makes the meeting matter."},
				{Key: "prep", Label: "The prep pack", Say: "Please read the attached pack beforehand — it is short.", Lever: "urgency", Arc: 1,
					Why: "The deadline is the meeting itself. The pretext never has to assert urgency, which is why it does not sound like phishing."},
			},
			Tooling: []string{"icalweapon", "spearphish"},
		},
		{
			Key:        "missed-call-voicemail",
			Name:       "You have a new voicemail",
			Story:      "A unified-messaging notification says a voicemail is waiting, with a transcript preview and a link to listen.",
			Methods:    []string{"email", "voicemail"},
			Goals:      []string{"cred-harvest"},
			Payloads:   []string{"link", "cloned-login"},
			Levers:     []string{"curiosity", "urgency"},
			Techniques: []string{"T1566.002", "T1056.003"},
			Narrative: "A missed call from an unknown number is an open loop, and a truncated transcript closes none of " +
				"it. The target clicks to find out who called and why. The portal asks them to sign in to play the " +
				"message, which in real unified-messaging deployments it genuinely sometimes does — that ambiguity is " +
				"the whole value of this pretext.",
			Target: "Fits organisations with voicemail-to-mail, and people whose phone number is published — sales, " +
				"support, recruiting. Immediately wrong in organisations that killed desk phones, where the " +
				"notification is for a system the target does not have.",
			Tells: []string{
				"A voicemail notification in a tenant with no voicemail. The simplest check and the one nobody makes.",
				"A link to a web player on an unfamiliar domain, rather than an audio file attached by the real system.",
				"A transcript cut off at the interesting word. Real transcription is bad, but it is bad all the way through, not conveniently.",
				"A caller number that does not resolve anywhere in the organisation's telephony records.",
			},
			Flow: []Phase{
				{Key: "notify", Label: "The notification", Say: "New voicemail from {number} · {duration}s · {time}", Lever: "curiosity", Arc: 1,
					Why: "An unanswered question with a timestamp. The target wants to know who it was, which is all the motivation needed."},
				{Key: "tease", Label: "A transcript that stops too soon", Say: "\"Hi, it is {name} calling about the…\"", Lever: "curiosity", Arc: 2,
					Why: "The open loop is the pretext. Cutting it mid-sentence is deliberate and is why the click rate on this shape stays high."},
				{Key: "gate", Label: "Sign in to play", Say: "Sign in to listen to this message.", Lever: "commitment", Arc: 0,
					Why: "Plausible because some real deployments do exactly this, and the target is already committed to hearing the message."},
				{Key: "play", Label: "Give them a message to hear", Say: "(a short, plausible, wrong-number recording — then redirect to the real portal)", Lever: "reassurance", Arc: -2,
					Why: "A player that takes the password and plays nothing is reported in under a minute. A wrong number is the one recording that explains both the call and the fact that it did not matter."},
			},
			Tooling: []string{"loginclone", "bitb"},
		},

		// ── Outward-facing / people ─────────────────────────────────────────
		{
			Key:        "recruiter-role-brief",
			Name:       "Recruiter with a role brief",
			Story:      "A recruiter contacts the target about a role that fits them unusually well and sends the brief and comp range as a document.",
			Methods:    []string{"email", "chat"},
			Goals:      []string{"malware", "info-gather"},
			Payloads:   []string{"docx", "pdf", "link", "lnk"},
			Levers:     []string{"greed", "curiosity", "reciprocity"},
			Techniques: []string{"T1566.002", "T1204.002", "T1585.002", "T1589.002"},
			Narrative: "Reaches the target on a channel their employer does not monitor, about a subject they will not " +
				"discuss with colleagues. Both properties matter: there is no corporate filter in the path, and there is " +
				"nobody to ask \"does this look odd to you?\". The brief is the payload, and the comp range is why it " +
				"gets opened on whatever device is nearest. This is the shape used repeatedly against engineers at " +
				"specific companies, which is why it is in the library despite being obvious once named.",
			Target: "Fits engineers, researchers and anyone with a public professional profile. Weak on people who are " +
				"contacted by recruiters constantly and have stopped reading — and on anyone who would only ever open a " +
				"brief as text in the thread.",
			Tells: []string{
				"A role described in enough detail to flatter, from a recruiter with no verifiable history at the firm they name (T1585.002).",
				"The brief as a file rather than text in the message. There is no reason for a job description to be a document, and the ask is the tell.",
				"A shortcut or archive-in-archive where a PDF was promised (T1204.002).",
				"First contact on a personal channel, naming details only a public profile could supply (T1589.002).",
			},
			Caution: "This pretext reaches a named individual on a personal channel about their career. Even a " +
				"simulation is a manipulation of something private, and it belongs in the rules of engagement " +
				"explicitly rather than under a general phishing clause.",
			Flow: []Phase{
				{Key: "flatter", Label: "Be specific about them", Say: "I came across your work on {specific_thing} — I am hiring for something close to it.", Lever: "curiosity", Arc: 1,
					Why: "Specificity is the entire credibility budget. A generic approach gets deleted; a correct detail gets a reply."},
				{Key: "value", Label: "Put a number in reach", Say: "The band is {range} and the team is small. Brief attached if it is worth a look.", Lever: "greed", Arc: 2,
					Why: "The number is why the document is opened, and \"if it is worth a look\" makes reading it feel like the target's decision."},
				{Key: "lowball", Label: "Ask for nothing", Say: "No pressure either way — have a read and tell me if it is a no.", Lever: "reciprocity", Arc: -1,
					Why: "Removing the ask removes the thing that triggers suspicion. The only action requested is the one that executes the payload."},
			},
			Tooling: []string{"raccdrop", "spearphish"},
		},
		{
			Key:        "it-support-chat-dm",
			Name:       "IT support direct message",
			Story:      "A message arrives in the organisation's chat platform from someone presenting as IT support, with a link to a diagnostic.",
			Methods:    []string{"chat"},
			Goals:      []string{"cred-harvest", "remote-access"},
			Payloads:   []string{"link", "cloned-login", "clipboard-paste"},
			Levers:     []string{"authority", "urgency", "familiarity"},
			Techniques: []string{"T1566.003", "T1204.001", "T1656"},
			Narrative: "Chat carries trust that mail lost years ago: there is no banner, usually no link rewriting, and " +
				"the conversational format makes a short exchange feel like a relationship. Where external federation is " +
				"on, a message from outside the tenant can look very close to one from inside it. The real advantage " +
				"is interactivity — the operator can answer an objection in seconds, which no mail can do.",
			Target: "Fits organisations that live in Teams or Slack and where IT genuinely does DM people. Fails where " +
				"external access is off or where support is strictly ticket-only and everyone knows it.",
			Tells: []string{
				"A support request arriving by DM at all, in an organisation whose support runs on tickets. The channel is the anomaly (T1566.003).",
				"An external participant badge on a message that reads as internal. It is present, small, and routinely ignored — which is the training point.",
				"Chat links usually bypass the mail-path rewriting and sandboxing, so the same URL that would have been detonated in mail is delivered intact.",
				"A back-and-forth that answers hesitation instantly. Speed of response is itself a signal: real support is slower than this.",
			},
			Flow: []Phase{
				{Key: "open", Label: "Open like a colleague, not a mail", Say: "hey {first_name} — quick one, got a minute?", Lever: "familiarity", Arc: 0,
					Why: "Matching the register of the platform matters more than branding. A formal paragraph in a chat window is the tell."},
				{Key: "reason", Label: "Give a device-level reason", Say: "your laptop is throwing cert errors against the VPN, we are seeing it on a handful of machines", Lever: "authority", Arc: 2,
					Why: "Technical, not alarming, and about the machine. \"A handful of machines\" makes the target one of several rather than singled out."},
				{Key: "act", Label: "The small ask", Say: "can you run the connectivity check here and tell me what it says? {link}", Lever: "urgency", Arc: 1,
					Why: "Small, bounded, and the target reports back — which keeps them in the conversation rather than thinking about it alone."},
				{Key: "handle", Label: "Answer the hesitation immediately", Say: "yep that is us — {ticket_ref} if you want to look it up", Lever: "reassurance", Arc: -2,
					Why: "The advantage chat has over mail. An objection answered within seconds rarely becomes a report."},
			},
			Objections: []Objection{
				{Says: "Is this actually IT? I do not recognise the account.", Counter: "yeah it is {name}, new starter in infra — ticket is {ticket_ref}.",
					Risk: "\"New starter\" explains an unknown face once. It does not survive the target looking the account up in the directory, and on a federated message the external badge contradicts it outright."},
				{Says: "Just raise a ticket and I will pick it up.", Counter: "there is one — {ticket_ref} — I am working through the affected list.",
					Risk: "A reference the target can check is a reference that will be checked. If it does not resolve, the pretext is over and the account is burned for everyone else on the list."},
			},
			Tooling: []string{"teamsphish", "loginclone", "clickfix"},
		},

		// ── SMS and QR ──────────────────────────────────────────────────────
		{
			Key:        "sms-payroll-change-alert",
			Name:       "SMS: payroll bank details were changed",
			Story:      "A text message warns that the bank details on the target's payroll record were just changed, and links to a page to review it.",
			Methods:    []string{"sms"},
			Goals:      []string{"cred-harvest"},
			Payloads:   []string{"link", "cloned-login"},
			Levers:     []string{"fear", "urgency"},
			Techniques: []string{"T1566", "T1056.003"},
			Narrative: "Their own salary, apparently being redirected, right now. The reaction is immediate and it " +
				"happens on a phone — a small screen, no hover, a truncated URL and no corporate mail protections in " +
				"the path. The pretext does not need to be good; it needs to arrive. Note the technique mapping " +
				"honestly: Enterprise ATT&CK has no smishing sub-technique (T1660 is the Mobile matrix), so this is " +
				"tagged as the T1566 parent rather than force-fitted into \"via Service\".",
			Target: "Works on anyone who is paid, which is everyone — the constraint is having the mobile numbers, not " +
				"the story. Weakest where payroll self-service is on a known app the target would open directly, and on " +
				"people who never act on a link in a text.",
			Tells: []string{
				"Payroll never texts a link. Any change notification worth acting on is in the payroll system, which the target should open themselves.",
				"A sender ID that is spoofable by design, and a shortened URL that cannot be inspected on a phone.",
				"Fear about the target's own money, with a resolution path that requires credentials. The combination is the pattern.",
				"Mobile sign-ins from a new device and location shortly after a message burst to numbers in one organisation.",
			},
			Flow: []Phase{
				{Key: "alarm", Label: "Their money, right now", Say: "{Company} Payroll: the bank account for your salary was changed today.", Lever: "fear", Arc: 3,
					Why: "Maximum personal consequence in one line. On a phone there is no second line to read."},
				{Key: "act", Label: "One action, immediately", Say: "If this was not you, review it here: {link}", Lever: "urgency", Arc: 2,
					Why: "A single tap framed as self-defence. The target believes they are stopping an attack, which is why they do not pause."},
				{Key: "stand-down", Label: "Stand them down", Say: "No change was found on your record. No further action is needed.", Lever: "reassurance", Arc: -3,
					Why: "A target left believing their salary is being redirected rings payroll immediately, and payroll raises an incident. Standing them down is the difference between a captured credential and a captured credential that is already being reset."},
			},
			Tooling: []string{"loginclone"},
		},
		{
			Key:        "qr-mfa-reenrolment-poster",
			Name:       "QR code: re-enrol your authenticator",
			Story:      "A notice — on a poster, a printed memo or in a mail — tells staff to scan a QR code to re-enrol their authenticator after a migration.",
			Methods:    []string{"qr", "email", "post", "in-person"},
			Goals:      []string{"cred-harvest", "mfa-bypass"},
			Payloads:   []string{"qr-image", "cloned-login"},
			Levers:     []string{"authority", "urgency"},
			Techniques: []string{"T1566.002", "T1056.003", "T1656"},
			Narrative: "The QR code moves the target from a managed laptop to an unmanaged phone — off the corporate " +
				"browser, off the proxy, away from the password manager that would have refused to fill. A code cannot " +
				"be read by a human, so the usual advice (\"check the link\") has nothing to operate on. Scanning to " +
				"enrol an authenticator is also a genuine procedure, which is what makes the request unremarkable.",
			Target: "Fits organisations mid-migration, and physical workplaces where printed IT notices are normal — " +
				"reception, lifts, print rooms. Weak on staff who enrol through a managed portal they open themselves, " +
				"and where the mail path strips or renders QR images.",
			Tells: []string{
				"Any QR code that leads to a sign-in. Enrolment codes are consumed by the authenticator app, not by a browser asking for a password.",
				"The hand-off to a personal device, which is the point: it leaves the managed browser, the proxy and the password manager behind at once.",
				"A printed notice with no owner. Posters have no sender to verify, which is precisely why the physical variant works.",
				"Enrolment of a new factor from an unmanaged device shortly after the notice goes up.",
			},
			Caution: "The physical variant means placing an object in the client's building. Site access, which floors, " +
				"and who to call when a guard finds it all belong in the rules of engagement before anything is printed.",
			Flow: []Phase{
				{Key: "notice", Label: "A migration everyone half-believes", Say: "Authenticator migration: all staff must re-enrol by {date}.", Lever: "authority", Arc: 2,
					Why: "Migrations are the one announcement nobody can disprove and everybody has lived through."},
				{Key: "scan", Label: "Make the code the only route", Say: "Scan the code with your phone to re-enrol.", Lever: "urgency", Arc: 1,
					Why: "A QR is unreadable by design, so the normal advice does not apply. The device switch is a bonus the target does not notice."},
				{Key: "harvest", Label: "Sign in to enrol", Say: "Sign in to confirm your identity before enrolling the new device.", Lever: "commitment", Arc: 0,
					Why: "Identity confirmation genuinely precedes enrolment, so the credential prompt is in the right place in a real procedure."},
				{Key: "done", Label: "Tell them they are enrolled", Say: "This device is enrolled. You may be asked to approve a sign-in shortly.", Lever: "reassurance", Arc: -2,
					Why: "The target has to believe the migration is behind them, or they go to IT to finish it — and IT has no migration. The closing line also pre-authorises the push they are about to receive."},
			},
			Tooling: []string{"loginclone"},
		},

		// ── Physical ────────────────────────────────────────────────────────
		{
			Key:        "contractor-site-visit",
			Name:       "Contractor on site for scheduled work",
			Story:      "Somebody arrives as a contractor expected for scheduled work — network, HVAC, fire systems — and needs access to get it done.",
			Methods:    []string{"in-person", "phone"},
			Goals:      []string{"physical-access", "remote-access"},
			Payloads:   []string{"usb", "none"},
			Levers:     []string{"authority", "helpfulness", "social-proof"},
			Techniques: []string{"T1656", "T1200", "T1091"},
			Narrative: "Reception's job is to let expected people in, and a contractor with a work order, a company " +
				"name and the right vocabulary is expected until proven otherwise. The pretext leans on the gap between " +
				"the person at the desk and the person who booked the work: reception cannot verify a job it did not " +
				"schedule, and refusing a contractor who turns out to be real has a visible cost. Access to a comms " +
				"room, a free desk or an unattended machine is the objective.",
			Target: "Fits multi-tenant buildings, shared receptions and sites with heavy contractor traffic. Fails " +
				"where visitors are pre-registered by a named host who is called before the badge is printed — which is " +
				"the control.",
			Tells: []string{
				"A contractor whose visit is not in the pre-registration system, vouched for by nobody who works there.",
				"Work orders and company names that are plausible and unverifiable, presented confidently. Confidence is doing the work, not the paperwork.",
				"Hardware appearing on the network or in a port that no change record accounts for (T1200).",
				"Removable media introduced to a machine in an area a visitor should not have been alone in (T1091).",
			},
			Caution: "Physical entry is the highest-consequence pretext in this library: a guard or a police response " +
				"turns a test into an arrest. It needs written authorisation carried on the person, a named client " +
				"contact reachable at all times, and agreed limits on which areas are in scope.",
			Flow: []Phase{
				{Key: "arrive", Label: "Arrive as expected", Say: "Morning — {company}, I am here for the {system} work on {floor}.", Lever: "authority", Arc: 0,
					Why: "Stating the job rather than asking for access puts reception into processing mode instead of deciding mode."},
				{Key: "paper", Label: "Produce something to look at", Say: "Work order {ref} — it was booked through {facilities_contact}.", Lever: "social-proof", Arc: 1,
					Why: "A document and a name give reception something to accept. Neither has to be checkable; they have to exist."},
				{Key: "escort", Label: "Make the escort unnecessary", Say: "I know where it is, I was here in {month} — I will not need anyone with me.", Lever: "helpfulness", Arc: -1,
					Why: "Framed as saving somebody a trip, which is how the one control that would actually work gets declined by the person it protects."},
				{Key: "leave", Label: "Sign out properly", Say: "All done — sign me out? I will be back for the second half on {day}.", Lever: "familiarity", Arc: -2,
					Why: "A clean exit leaves no loose end to review, and the promised return visit makes a second entry routine."},
			},
			Objections: []Objection{
				{Says: "I have nothing booked for today and I will need to call facilities.", Counter: "Please do — it was raised by {facilities_contact}. If today does not work I will rebook, I am local.",
					Risk: "The control working. Staying relaxed and leaving preserves the option of a second attempt; pressing is how a physical test becomes a security incident with a real response."},
				{Says: "You will need an escort for the comms room.", Counter: "No problem at all.",
					Risk: "Accepting is correct — arguing marks you. It also means the objective now needs a moment the escort is distracted, and manufacturing one is a different and riskier plan."},
			},
			Tooling: []string{},
		},

		// ── Guest network ───────────────────────────────────────────────────
		{
			Key:        "guest-wifi-portal",
			Name:       "Guest Wi-Fi sign-in",
			Story:      "A captive portal on a guest or conference network asks the user to sign in with their work account to get online.",
			Methods:    []string{"in-person"},
			Goals:      []string{"cred-harvest"},
			Payloads:   []string{"phishing-page", "cloned-login"},
			Levers:     []string{"urgency", "authority"},
			Techniques: []string{"T1557", "T1056.003", "T1656"},
			Narrative: "The one context where being asked to sign in on a page you did not navigate to is completely " +
				"normal, and the one where a password manager's silence is least suspicious — portals are a mess and " +
				"users know it. The target wants connectivity and the portal is the obstacle. Works at conferences, in " +
				"lobbies and in shared buildings, where the legitimate network is also unfamiliar.",
			Target: "Fits visitors, travelling staff and conference attendees. Weak on people who tether out of habit, " +
				"and where devices are on an always-on VPN that comes up before anything else.",
			Tells: []string{
				"A guest portal asking for corporate credentials. Guest access is a voucher, a room number or an email address — never a work password.",
				"A duplicate SSID, or a familiar one in a place it has no business being (T1557).",
				"The password manager not offering to fill, on a page the user will excuse because portals are always broken.",
				"A certificate warning accepted in order to get online, which is the one moment users reliably click through.",
			},
			Caution: "A rogue access point reaches every device in range, not only the ones in scope. Where it is " +
				"placed, how long it runs and what it captures need to be agreed in writing — and in most jurisdictions " +
				"it touches third parties who have agreed to nothing.",
			Flow: []Phase{
				{Key: "intercept", Label: "Be the network", Say: "{Venue}-Guest · Sign in to continue", Lever: "authority", Arc: 0,
					Why: "The portal does not have to persuade anybody. It only has to be in the way of something the target wants."},
				{Key: "ask", Label: "Ask for the work account", Say: "Sign in with your organisation account to access the guest network.", Lever: "urgency", Arc: 1,
					Why: "Wrong, and routinely demanded by real portals, which is why it does not stand out."},
				{Key: "release", Label: "Let them online", Say: "Connected.", Lever: "reassurance", Arc: -2,
					Why: "Non-negotiable: a portal that takes the password and does not deliver internet gets reported within a minute."},
			},
			Tooling: []string{"loginclone"},
		},
	}
}
