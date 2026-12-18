//go:build !nocap_mail

package command

// Internal spear-phishing (T1534): SMTP send through the target's own relay.

func registerCapMail(e *Executor) {
	e.Register(NewSpearphishCommand())
}
