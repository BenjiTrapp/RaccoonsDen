package webweapon

import (
	"encoding/json"
	"sort"
	"strings"
)

// Localisation of the ClickFix lure.
//
// WHY THIS MATTERS OPERATIONALLY: the three paste-and-run steps are the only part
// of the page the victim has to UNDERSTAND. A German user reading "Press Windows + R
// to open the Run dialog" under a German-looking Microsoft page is the tell that
// breaks the pretext — and worse, their Windows labels the key Strg, not Ctrl, so the
// English instruction is not merely foreign, it is wrong.
//
// THREE MODES, deliberately mirroring the colour-scheme design:
//
//   - "" (empty) — English. Byte-identical to the 1:1 port; the default, so nothing
//     changes for anyone who does not ask for a language.
//   - a code ("de", "fr", …) — that language, FIXED. The document contains exactly
//     one language and no language JS: what you preview is what the victim sees.
//   - "auto" — English in the markup, plus a small script that reads
//     navigator.languages and rewrites the localisable nodes. The page then matches
//     whatever the victim's browser is set to, with English as the fallback for a
//     language we do not carry.
//
// WHAT IS LOCALISED: the step instructions (including the correct modifier-key names
// for that locale), the page title, heading, note, button, footer, the "Copied"
// badge, the fake progress messages and the verifying/verified button states — plus
// the <html lang> attribute, which browsers and screen readers actually act on.
//
// WHAT IS NOT: the operator's own overrides (a custom heading stays exactly as typed,
// in every language — see autoDict, which omits overridden slots), the decoy token,
// and the preview banner, which is operator-facing and never present in a live build.
//
// TRANSLATION HONESTY: brand-specific wording is authored where the real localised
// copy is known (see brandCopy and LocaleCoverage, which reports the exact matrix
// rather than leaving the operator to guess). Everywhere else a language falls back
// to that language's generic verification vocabulary — correct and idiomatic, but not
// the brand's official string. LocaleCoverage is surfaced in the designer for this
// reason.

// Locale is one language's complete set of lure strings.
type Locale struct {
	Code string // BCP-47 primary subtag, also the <html lang> value
	Name string // endonym, as shown in the designer
	Eng  string // English name, so an operator who does not read the endonym can tell

	// Step instructions, per host OS. The modifier-key names are part of the string
	// because they are LOCALE-dependent, not just translated: a German keyboard is
	// labelled Strg, a French one Maj for Shift, a Spanish one Intro for Enter.
	StepWinOpen, StepWinPaste string
	StepMacOpen, StepMacPaste string
	StepLinOpen, StepLinPaste string
	StepDone                  string

	// Generic verification chrome — the fallback for any brand without authored
	// copy in this language.
	Title, Heading, Note, CheckLbl, Button, Footer string
	StatusMsgs                                     []string

	// Widget strings.
	Copied, Verifying, Verified string

	// BITB window strings. SSLSecure/SSLCookies/SSLSettings are Chrome's OWN localised
	// site-information panel labels — a fake padlock dropdown reading "Connection is
	// secure" inside an otherwise German window is the same kind of tell the English
	// ClickFix steps were. BITBSignIn and the portal strings are the neutral landing
	// page's wording.
	SSLSecure, SSLCookies, SSLSettings string
	BITBSignIn                         string
	BITBPortalTitle, BITBPortalNote    string
}

// BrandCopy is a brand's own wording in one language. Empty fields fall back to the
// locale's generic chrome, so a partial entry is legitimate.
type BrandCopy struct {
	Title, Heading, Note, CheckLbl, Button, Footer string
	StatusMsgs                                     []string
}

// locales holds every supported language. English is present so the designer can
// list it and so "auto" can describe its own fallback, but it is never applied:
// localise() short-circuits on "en" to keep an English build byte-identical to the
// original port.
var locales = map[string]Locale{
	"en": {
		Code: "en", Name: "English", Eng: "English",
		StepWinOpen:  `Press <strong>Windows + R</strong> to open the Run dialog`,
		StepWinPaste: `Press <strong>Ctrl + V</strong> to paste, then press <strong>Enter</strong>`,
		StepMacOpen:  `Press <strong>&#8984; Space</strong>, type <strong>Terminal</strong> and press <strong>Return</strong>`,
		StepMacPaste: `Press <strong>&#8984; V</strong> to paste, then press <strong>Return</strong>`,
		StepLinOpen:  `Open a terminal with <strong>Ctrl + Alt + T</strong>`,
		StepLinPaste: `Press <strong>Ctrl + Shift + V</strong> to paste, then press <strong>Enter</strong>`,
		StepDone:     `The verification process will complete <strong>automatically</strong>`,
		Title:        "Verification Required", Heading: "Verify you are human",
		Note:     "Complete the following step to confirm you are not a robot.",
		CheckLbl: "I'm not a robot — verify", Button: "Verify", Footer: "Security check",
		StatusMsgs: []string{"Checking connection…", "Reviewing session…", "Confirming details…", "Verification complete."},
		Copied:     "Copied", Verifying: "Verifying…", Verified: "Verified",
		SSLSecure: "Connection is secure", SSLCookies: "Cookies and site data", SSLSettings: "Site settings",
		BITBSignIn: "Sign in", BITBPortalTitle: "Sign in to continue",
		BITBPortalNote: "This document is shared with your organisation. Sign in with your work account to open it.",
	},
	"de": {
		Code: "de", Name: "Deutsch", Eng: "German",
		// "Ausführen" is what the Run dialog is called on a German Windows, and the
		// key is labelled Strg — an English instruction here is wrong, not just foreign.
		StepWinOpen:  `Drücken Sie <strong>Windows + R</strong>, um das Dialogfeld „Ausführen“ zu öffnen`,
		StepWinPaste: `Drücken Sie <strong>Strg + V</strong> zum Einfügen und dann <strong>Enter</strong>`,
		StepMacOpen:  `Drücken Sie <strong>&#8984; Leertaste</strong>, geben Sie <strong>Terminal</strong> ein und drücken Sie <strong>Return</strong>`,
		StepMacPaste: `Drücken Sie <strong>&#8984; V</strong> zum Einfügen und dann <strong>Return</strong>`,
		StepLinOpen:  `Öffnen Sie ein Terminal mit <strong>Strg + Alt + T</strong>`,
		StepLinPaste: `Drücken Sie <strong>Strg + Umschalt + V</strong> zum Einfügen und dann <strong>Enter</strong>`,
		StepDone:     `Die Überprüfung wird <strong>automatisch</strong> abgeschlossen`,
		Title:        "Überprüfung erforderlich", Heading: "Bestätigen Sie, dass Sie ein Mensch sind",
		Note:     "Führen Sie den folgenden Schritt aus, um zu bestätigen, dass Sie kein Roboter sind.",
		CheckLbl: "Ich bin kein Roboter — bestätigen", Button: "Bestätigen", Footer: "Sicherheitsüberprüfung",
		StatusMsgs: []string{"Verbindung wird geprüft…", "Sitzung wird überprüft…", "Angaben werden bestätigt…", "Überprüfung abgeschlossen."},
		Copied:     "Kopiert", Verifying: "Wird überprüft…", Verified: "Bestätigt",
		SSLSecure: "Die Verbindung ist sicher", SSLCookies: "Cookies und Websitedaten", SSLSettings: "Website-Einstellungen",
		BITBSignIn: "Anmelden", BITBPortalTitle: "Zum Fortfahren anmelden",
		BITBPortalNote: "Dieses Dokument wurde mit Ihrer Organisation geteilt. Melden Sie sich mit Ihrem Geschäftskonto an, um es zu öffnen.",
	},
	"fr": {
		Code: "fr", Name: "Français", Eng: "French",
		StepWinOpen:  `Appuyez sur <strong>Windows + R</strong> pour ouvrir la boîte de dialogue Exécuter`,
		StepWinPaste: `Appuyez sur <strong>Ctrl + V</strong> pour coller, puis sur <strong>Entrée</strong>`,
		StepMacOpen:  `Appuyez sur <strong>&#8984; Espace</strong>, tapez <strong>Terminal</strong> et appuyez sur <strong>Retour</strong>`,
		StepMacPaste: `Appuyez sur <strong>&#8984; V</strong> pour coller, puis sur <strong>Retour</strong>`,
		StepLinOpen:  `Ouvrez un terminal avec <strong>Ctrl + Alt + T</strong>`,
		StepLinPaste: `Appuyez sur <strong>Ctrl + Maj + V</strong> pour coller, puis sur <strong>Entrée</strong>`,
		StepDone:     `La vérification se terminera <strong>automatiquement</strong>`,
		Title:        "Vérification requise", Heading: "Vérifiez que vous êtes humain",
		Note:     "Effectuez l'étape suivante pour confirmer que vous n'êtes pas un robot.",
		CheckLbl: "Je ne suis pas un robot — vérifier", Button: "Vérifier", Footer: "Contrôle de sécurité",
		StatusMsgs: []string{"Vérification de la connexion…", "Examen de la session…", "Confirmation des informations…", "Vérification terminée."},
		Copied:     "Copié", Verifying: "Vérification…", Verified: "Vérifié",
		SSLSecure: "La connexion est sécurisée", SSLCookies: "Cookies et données de site", SSLSettings: "Paramètres du site",
		BITBSignIn: "Se connecter", BITBPortalTitle: "Connectez-vous pour continuer",
		BITBPortalNote: "Ce document est partagé avec votre organisation. Connectez-vous avec votre compte professionnel pour l'ouvrir.",
	},
	"es": {
		Code: "es", Name: "Español", Eng: "Spanish",
		StepWinOpen:  `Pulse <strong>Windows + R</strong> para abrir el cuadro de diálogo Ejecutar`,
		StepWinPaste: `Pulse <strong>Ctrl + V</strong> para pegar y después <strong>Intro</strong>`,
		StepMacOpen:  `Pulse <strong>&#8984; Espacio</strong>, escriba <strong>Terminal</strong> y pulse <strong>Retorno</strong>`,
		StepMacPaste: `Pulse <strong>&#8984; V</strong> para pegar y después <strong>Retorno</strong>`,
		StepLinOpen:  `Abra un terminal con <strong>Ctrl + Alt + T</strong>`,
		StepLinPaste: `Pulse <strong>Ctrl + Mayús + V</strong> para pegar y después <strong>Intro</strong>`,
		StepDone:     `La verificación se completará <strong>automáticamente</strong>`,
		Title:        "Verificación necesaria", Heading: "Verifique que es una persona",
		Note:     "Complete el siguiente paso para confirmar que no es un robot.",
		CheckLbl: "No soy un robot — verificar", Button: "Verificar", Footer: "Control de seguridad",
		StatusMsgs: []string{"Comprobando la conexión…", "Revisando la sesión…", "Confirmando los datos…", "Verificación completada."},
		Copied:     "Copiado", Verifying: "Verificando…", Verified: "Verificado",
		SSLSecure: "La conexión es segura", SSLCookies: "Cookies y datos del sitio", SSLSettings: "Configuración del sitio",
		BITBSignIn: "Iniciar sesión", BITBPortalTitle: "Inicie sesión para continuar",
		BITBPortalNote: "Este documento se ha compartido con su organización. Inicie sesión con su cuenta profesional para abrirlo.",
	},
	"it": {
		Code: "it", Name: "Italiano", Eng: "Italian",
		StepWinOpen:  `Premi <strong>Windows + R</strong> per aprire la finestra Esegui`,
		StepWinPaste: `Premi <strong>Ctrl + V</strong> per incollare, poi <strong>Invio</strong>`,
		StepMacOpen:  `Premi <strong>&#8984; Spazio</strong>, digita <strong>Terminale</strong> e premi <strong>Invio</strong>`,
		StepMacPaste: `Premi <strong>&#8984; V</strong> per incollare, poi <strong>Invio</strong>`,
		StepLinOpen:  `Apri un terminale con <strong>Ctrl + Alt + T</strong>`,
		StepLinPaste: `Premi <strong>Ctrl + Maiusc + V</strong> per incollare, poi <strong>Invio</strong>`,
		StepDone:     `La verifica si completerà <strong>automaticamente</strong>`,
		Title:        "Verifica richiesta", Heading: "Verifica di essere umano",
		Note:     "Completa il passaggio seguente per confermare che non sei un robot.",
		CheckLbl: "Non sono un robot — verifica", Button: "Verifica", Footer: "Controllo di sicurezza",
		StatusMsgs: []string{"Verifica della connessione…", "Controllo della sessione…", "Conferma dei dati…", "Verifica completata."},
		Copied:     "Copiato", Verifying: "Verifica in corso…", Verified: "Verificato",
		SSLSecure: "La connessione è sicura", SSLCookies: "Cookie e dati dei siti", SSLSettings: "Impostazioni sito",
		BITBSignIn: "Accedi", BITBPortalTitle: "Accedi per continuare",
		BITBPortalNote: "Questo documento è condiviso con la tua organizzazione. Accedi con il tuo account aziendale per aprirlo.",
	},
	"nl": {
		Code: "nl", Name: "Nederlands", Eng: "Dutch",
		StepWinOpen:  `Druk op <strong>Windows + R</strong> om het venster Uitvoeren te openen`,
		StepWinPaste: `Druk op <strong>Ctrl + V</strong> om te plakken en daarna op <strong>Enter</strong>`,
		StepMacOpen:  `Druk op <strong>&#8984; Spatiebalk</strong>, typ <strong>Terminal</strong> en druk op <strong>Return</strong>`,
		StepMacPaste: `Druk op <strong>&#8984; V</strong> om te plakken en daarna op <strong>Return</strong>`,
		StepLinOpen:  `Open een terminal met <strong>Ctrl + Alt + T</strong>`,
		StepLinPaste: `Druk op <strong>Ctrl + Shift + V</strong> om te plakken en daarna op <strong>Enter</strong>`,
		StepDone:     `De verificatie wordt <strong>automatisch</strong> voltooid`,
		Title:        "Verificatie vereist", Heading: "Bevestig dat u een mens bent",
		Note:     "Voer de volgende stap uit om te bevestigen dat u geen robot bent.",
		CheckLbl: "Ik ben geen robot — bevestigen", Button: "Bevestigen", Footer: "Veiligheidscontrole",
		StatusMsgs: []string{"Verbinding controleren…", "Sessie beoordelen…", "Gegevens bevestigen…", "Verificatie voltooid."},
		Copied:     "Gekopieerd", Verifying: "Bezig met bevestigen…", Verified: "Bevestigd",
		SSLSecure: "De verbinding is beveiligd", SSLCookies: "Cookies en sitegegevens", SSLSettings: "Site-instellingen",
		BITBSignIn: "Inloggen", BITBPortalTitle: "Log in om door te gaan",
		BITBPortalNote: "Dit document is gedeeld met uw organisatie. Log in met uw werkaccount om het te openen.",
	},
	"pt": {
		Code: "pt", Name: "Português", Eng: "Portuguese",
		StepWinOpen:  `Pressione <strong>Windows + R</strong> para abrir a caixa de diálogo Executar`,
		StepWinPaste: `Pressione <strong>Ctrl + V</strong> para colar e depois <strong>Enter</strong>`,
		StepMacOpen:  `Pressione <strong>&#8984; Espaço</strong>, digite <strong>Terminal</strong> e pressione <strong>Return</strong>`,
		StepMacPaste: `Pressione <strong>&#8984; V</strong> para colar e depois <strong>Return</strong>`,
		StepLinOpen:  `Abra um terminal com <strong>Ctrl + Alt + T</strong>`,
		StepLinPaste: `Pressione <strong>Ctrl + Shift + V</strong> para colar e depois <strong>Enter</strong>`,
		StepDone:     `A verificação será concluída <strong>automaticamente</strong>`,
		Title:        "Verificação necessária", Heading: "Confirme que é humano",
		Note:     "Conclua o passo seguinte para confirmar que não é um robô.",
		CheckLbl: "Não sou um robô — confirmar", Button: "Confirmar", Footer: "Verificação de segurança",
		StatusMsgs: []string{"A verificar a ligação…", "A analisar a sessão…", "A confirmar os dados…", "Verificação concluída."},
		Copied:     "Copiado", Verifying: "A verificar…", Verified: "Verificado",
		SSLSecure: "A ligação é segura", SSLCookies: "Cookies e dados do site", SSLSettings: "Definições do site",
		BITBSignIn: "Iniciar sessão", BITBPortalTitle: "Inicie sessão para continuar",
		BITBPortalNote: "Este documento foi partilhado com a sua organização. Inicie sessão com a sua conta profissional para o abrir.",
	},
	"pl": {
		Code: "pl", Name: "Polski", Eng: "Polish",
		StepWinOpen:  `Naciśnij <strong>Windows + R</strong>, aby otworzyć okno Uruchom`,
		StepWinPaste: `Naciśnij <strong>Ctrl + V</strong>, aby wkleić, a następnie <strong>Enter</strong>`,
		StepMacOpen:  `Naciśnij <strong>&#8984; Spacja</strong>, wpisz <strong>Terminal</strong> i naciśnij <strong>Return</strong>`,
		StepMacPaste: `Naciśnij <strong>&#8984; V</strong>, aby wkleić, a następnie <strong>Return</strong>`,
		StepLinOpen:  `Otwórz terminal, naciskając <strong>Ctrl + Alt + T</strong>`,
		StepLinPaste: `Naciśnij <strong>Ctrl + Shift + V</strong>, aby wkleić, a następnie <strong>Enter</strong>`,
		StepDone:     `Weryfikacja zakończy się <strong>automatycznie</strong>`,
		Title:        "Wymagana weryfikacja", Heading: "Potwierdź, że jesteś człowiekiem",
		Note:     "Wykonaj poniższy krok, aby potwierdzić, że nie jesteś robotem.",
		CheckLbl: "Nie jestem robotem — potwierdź", Button: "Potwierdź", Footer: "Kontrola bezpieczeństwa",
		StatusMsgs: []string{"Sprawdzanie połączenia…", "Przeglądanie sesji…", "Potwierdzanie danych…", "Weryfikacja zakończona."},
		Copied:     "Skopiowano", Verifying: "Weryfikowanie…", Verified: "Potwierdzono",
		SSLSecure: "Połączenie jest bezpieczne", SSLCookies: "Pliki cookie i dane witryn", SSLSettings: "Ustawienia witryny",
		BITBSignIn: "Zaloguj się", BITBPortalTitle: "Zaloguj się, aby kontynuować",
		BITBPortalNote: "Ten dokument został udostępniony Twojej organizacji. Zaloguj się za pomocą konta służbowego, aby go otworzyć.",
	},
}

// brandCopy holds brand-specific wording per language. It is INTENTIONALLY partial:
// a brand/language pair is only listed where the real product's localised copy is
// known well enough to reproduce, and LocaleCoverage() reports the matrix so the
// operator sees which combinations fall back to the generic vocabulary.
//
// Cloudflare is covered in every language because its interstitial is the most-seen
// page on the web and its localised strings are published verbatim. German is
// covered for every brand because it is the language this feature was built for.
var brandCopy = map[Brand]map[string]BrandCopy{
	BrandCloudflare: {
		"de": {Title: "Einen Moment …", Heading: "Bestätigen Sie, dass Sie ein Mensch sind",
			Note:   "Diese Seite wird von Cloudflare geschützt.<br>Schließen Sie die Überprüfung ab, um fortzufahren.",
			Button: "Zum Bestätigen klicken", Footer: `Leistung &amp; Sicherheit von <a href="#">Cloudflare</a>`,
			StatusMsgs: []string{"Verbindung wird geprüft…", "Sitzung wird überprüft…", "Angaben werden bestätigt…", "Überprüfung abgeschlossen."}},
		"fr": {Title: "Un instant …", Heading: "Vérifiez que vous êtes humain",
			Note:   "Cette page est protégée par Cloudflare.<br>Terminez la vérification pour continuer.",
			Button: "Cliquez pour vérifier", Footer: `Performance &amp; sécurité par <a href="#">Cloudflare</a>`},
		"es": {Title: "Un momento …", Heading: "Verifique que es una persona",
			Note:   "Esta página está protegida por Cloudflare.<br>Complete la verificación para continuar.",
			Button: "Haga clic para verificar", Footer: `Rendimiento y seguridad de <a href="#">Cloudflare</a>`},
		"it": {Title: "Un momento …", Heading: "Verifica di essere umano",
			Note:   "Questa pagina è protetta da Cloudflare.<br>Completa la verifica per continuare.",
			Button: "Clicca per verificare", Footer: `Prestazioni e sicurezza di <a href="#">Cloudflare</a>`},
		"nl": {Title: "Een moment …", Heading: "Bevestig dat u een mens bent",
			Note:   "Deze pagina wordt beschermd door Cloudflare.<br>Voltooi de verificatie om door te gaan.",
			Button: "Klik om te bevestigen", Footer: `Prestaties en beveiliging door <a href="#">Cloudflare</a>`},
		"pt": {Title: "Só um momento …", Heading: "Confirme que é humano",
			Note:   "Esta página está protegida pela Cloudflare.<br>Conclua a verificação para continuar.",
			Button: "Clique para confirmar", Footer: `Desempenho e segurança da <a href="#">Cloudflare</a>`},
		"pl": {Title: "Chwileczkę …", Heading: "Potwierdź, że jesteś człowiekiem",
			Note:   "Ta strona jest chroniona przez Cloudflare.<br>Ukończ weryfikację, aby kontynuować.",
			Button: "Kliknij, aby potwierdzić", Footer: `Wydajność i bezpieczeństwo od <a href="#">Cloudflare</a>`},
	},
	BrandMicrosoft: {
		"de": {Title: "Konto bestätigen", Heading: "Sicherheitsüberprüfung",
			Note:   "Zum Schutz Ihres Kontos müssen Sie die folgenden Schritte ausführen.",
			Button: "Jetzt bestätigen", Footer: `&copy; Microsoft Corporation. Alle Rechte vorbehalten.`,
			StatusMsgs: []string{"Verbindung mit Microsoft…", "Kontodaten werden geprüft…", "Anmeldung wird bestätigt…", "Überprüfung erfolgreich."}},
		"fr": {Title: "Vérifiez votre compte", Heading: "Vérification de sécurité",
			Note:   "Pour protéger votre compte, veuillez effectuer les étapes de vérification suivantes.",
			Button: "Vérifier maintenant", Footer: `&copy; Microsoft Corporation. Tous droits réservés.`},
		"es": {Title: "Verifique su cuenta", Heading: "Verificación de seguridad",
			Note:   "Para proteger su cuenta, complete los siguientes pasos de verificación.",
			Button: "Verificar ahora", Footer: `&copy; Microsoft Corporation. Todos los derechos reservados.`},
	},
	BrandGoogle: {
		"de": {Title: "Datenschutzfehler — Überprüfung", Heading: "Bestätigen Sie, dass Sie kein Roboter sind",
			Note:   "Für den Zugriff auf diese Seite ist eine zusätzliche Überprüfung erforderlich. Führen Sie die folgenden Schritte aus.",
			Button: "Bestätigen", Footer: `<a href="#">Datenschutz</a> &bull; <a href="#">Nutzungsbedingungen</a>`},
		"fr": {Title: "Erreur de confidentialité — vérification", Heading: "Vérifiez que vous n'êtes pas un robot",
			Note:   "Une vérification supplémentaire est nécessaire pour accéder à cette page. Veuillez effectuer les étapes ci-dessous.",
			Button: "Vérifier", Footer: `<a href="#">Confidentialité</a> &bull; <a href="#">Conditions</a>`},
	},
	BrandGitHub: {
		"de": {Title: "Kontoüberprüfung erforderlich", Heading: "Kontoüberprüfung erforderlich",
			Note:       "Auf Ihrem Konto wurde verdächtige Aktivität festgestellt. Schließen Sie die Überprüfung ab, um den Zugriff wiederherzustellen.",
			Button:     "Konto bestätigen",
			Footer:     `GitHub, Inc. &bull; <a href="#" style="color:var(--sub)">Nutzungsbedingungen</a> &bull; <a href="#" style="color:var(--sub)">Datenschutz</a>`,
			StatusMsgs: []string{"Konto wird geprüft…", "Sitzung wird überprüft…", "Angaben werden bestätigt…", "Konto bestätigt."}},
	},
	BrandAkamai: {
		"de": {Title: "Zugriffsprüfung", Heading: "Zusätzliche Überprüfung erforderlich",
			Note:   "Ihre Verbindung konnte nicht automatisch validiert werden. Führen Sie die folgenden Schritte aus, um fortzufahren.",
			Button: "Weiter", Footer: "Akamai Technologies, Inc.",
			StatusMsgs: []string{"Verbindung…", "Sitzung wird geprüft…", "Anfrage wird bestätigt…", "Abgeschlossen."}},
	},
	BrandFastly: {
		"de": {Title: "Zugriffsprüfung", Heading: "Zugriffsprüfung",
			Note:   "Ihre Anfrage erfordert eine zusätzliche Bestätigung, bevor sie verarbeitet werden kann. Führen Sie die folgenden Schritte aus.",
			Button: "JETZT BESTÄTIGEN", Footer: "Fastly, Inc. &bull; Edge Cloud Platform",
			StatusMsgs: []string{"Sitzung wird geprüft…", "Anfrage wird bestätigt…", "Einstellungen werden übernommen…", "Zugriff gewährt."}},
	},
}

// LocaleFor resolves a requested language. An unknown or empty code yields English,
// which is also what "auto" renders into the markup.
func LocaleFor(code string) Locale {
	c := normLang(code)
	if c == "" || c == langAuto {
		return locales["en"]
	}
	if l, ok := locales[c]; ok {
		return l
	}
	return locales["en"]
}

// langAuto is the sentinel for runtime language selection.
const langAuto = "auto"

// normLang reduces a user- or browser-supplied tag to a key in locales: lower-cased
// and cut at the first subtag separator, so "de-AT", "de_DE" and "DE" all mean "de".
func normLang(code string) string {
	c := strings.ToLower(strings.TrimSpace(code))
	if c == langAuto {
		return langAuto
	}
	if i := strings.IndexAny(c, "-_"); i > 0 {
		c = c[:i]
	}
	return c
}

// LocaleKeys lists the supported languages, English first (it is the default and the
// fallback) and the rest alphabetically by code.
func LocaleKeys() []string {
	out := make([]string, 0, len(locales))
	for k := range locales {
		if k != "en" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return append([]string{"en"}, out...)
}

// Languages returns the designer's language choices, including the "auto" entry.
func Languages() []ObfuscationInfo {
	out := []ObfuscationInfo{{
		Key: "", Label: "English (default)",
		Note: "The page as originally ported: English wording, one language in the document, no language script.",
	}}
	for _, k := range LocaleKeys() {
		if k == "en" {
			continue
		}
		l := locales[k]
		out = append(out, ObfuscationInfo{
			Key: k, Label: l.Name + " (" + l.Eng + ")",
			Note: "Renders the whole page in " + l.Eng + " with that locale's own modifier-key names — " +
				keySample(l) + " — and nothing else in the document. What you preview is what the victim sees.",
		})
	}
	return append(out, ObfuscationInfo{
		Key: langAuto, Label: "Auto (follow the victim's browser)",
		Note: "English in the markup plus a script that reads navigator.languages and rewrites the page into any of the " +
			itoa(len(locales)-1) + " other languages. The most convincing option for a multilingual target — " +
			"and the only one that puts every translation into the artifact and needs JavaScript to be right.",
	})
}

// keySample shows the locale's Windows paste keys, which is the detail that makes a
// localised lure correct rather than merely translated.
func keySample(l Locale) string {
	s := stripTags(l.StepWinPaste)
	if i := strings.Index(s, " "); i > 0 && len(s) > 40 {
		return strings.TrimSpace(s[:40]) + "…"
	}
	return s
}

// stripTags removes the <strong> markers from a step string for plain-text display.
func stripTags(s string) string {
	for {
		i := strings.IndexByte(s, '<')
		if i < 0 {
			return s
		}
		j := strings.IndexByte(s[i:], '>')
		if j < 0 {
			return s[:i]
		}
		s = s[:i] + s[i+j+1:]
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// LocaleCoverage reports, per language, which brands have their own authored copy and
// which fall back to that language's generic verification vocabulary. This is the
// honesty surface for the translations: rather than claiming "all brands, all
// languages", the designer shows the real matrix.
func LocaleCoverage() map[string][]string {
	out := map[string][]string{}
	for _, code := range LocaleKeys() {
		if code == "en" {
			continue
		}
		var branded []string
		for _, b := range ThemeKeys() {
			if _, ok := brandCopy[b][code]; ok {
				branded = append(branded, string(b))
			}
		}
		sort.Strings(branded)
		out[code] = branded
	}
	return out
}

// LocaleRestGaps is the honesty surface for localisation.
func LocaleRestGaps() []string {
	return []string{
		"A localised lure is only as convincing as its wording. Brand-specific copy is authored where the real localised string is known (see the coverage list in the designer — Cloudflare in every language, German for every brand); every other brand/language pair uses that language's GENERIC verification vocabulary, which is idiomatic but is not the brand's official text.",
		"The modifier-key names are locale-correct, not merely translated (German Strg, French Maj, Spanish Intro) — but a keyboard layout and a browser UI language are INDEPENDENT. A user with an English Windows and a German browser gets \"Strg + V\" for a key labelled Ctrl. Fixed-language mode lets you pin this to what you know about the target; auto mode cannot.",
		"Auto mode needs JavaScript and puts EVERY translation into the document: measured on a Cloudflare build it grows the page from 8.5 KB to 18.4 KB — it more than doubles it — and makes the artifact self-describing. A single HTML file carrying eight languages of \"verify you are human\" is a far better content signature than any one language alone. Pick a fixed language when you know the target's.",
		"Auto mode reads navigator.languages, which is the BROWSER's language preference — not the OS language, not the keyboard layout and not necessarily what the reader is most comfortable in. With JavaScript disabled the page stays English.",
		"In auto mode the rewrite happens in an inline script at the end of the body, so it normally lands before first paint — but on a slow render the victim can briefly see the English text. A fixed language has no such window.",
		"Your own wording overrides (title, heading, note, button, footer) are language-independent and are NOT translated: they stay exactly as typed in every language, which is deliberate — the tool must not silently rewrite operator text.",
		"Only left-to-right languages are offered. An RTL locale (Arabic, Hebrew) needs dir=\"rtl\" and mirrored layouts; the ported templates are LTR-authored, so a half-done RTL page would look broken rather than localised.",
	}
}

// localise returns the theme with its chrome replaced by one language's copy:
// brand-specific wording where authored, that language's generic vocabulary
// otherwise. English is the identity case — an English build stays byte-identical to
// the original 1:1 port.
func (t Theme) localise(loc Locale) Theme {
	if loc.Code == "" || loc.Code == "en" {
		return t
	}
	c := brandCopy[t.Key][loc.Code]

	t.Title = firstNonEmpty(c.Title, loc.Title)
	t.Heading = firstNonEmpty(c.Heading, loc.Heading)
	t.Note = firstNonEmpty(c.Note, loc.Note)
	t.CheckLbl = firstNonEmpty(c.CheckLbl, loc.CheckLbl)
	t.Button = firstNonEmpty(c.Button, loc.Button)
	footer := firstNonEmpty(c.Footer, loc.Footer)
	t.Footer, t.FooterText = footer, footer
	if len(c.StatusMsgs) > 0 {
		t.StatusMsgs = c.StatusMsgs
	} else {
		t.StatusMsgs = loc.StatusMsgs
	}
	return t
}

// badgeText renders the "Copied" badge for a locale, preserving the per-brand
// punctuation the ported templates use (Microsoft and Google exclaim, the rest do
// not) — that difference is part of the 1:1 port, so a translation keeps it.
func badgeText(t Theme, loc Locale) string {
	if t.BadgeExcl {
		return loc.Copied + "!"
	}
	return loc.Copied
}

// ── auto mode ───────────────────────────────────────────────────────────────

// l10nSlots are the document slots the auto-mode script rewrites. heading, subtext,
// steps and footer are addressed through data-l10n wrappers that exist ONLY in auto
// mode (see wrapL10n); button and badge use the ids the templates already carry.
var l10nSlots = []string{"heading", "subtext", "steps", "footer"}

// wrapL10n tags a render value so the auto-mode script can find it. In any other
// mode it returns the value untouched, which is what keeps a fixed-language document
// free of localisation scaffolding.
//
// The steps block contains <div> children and always sits inside <div class="steps">,
// so it is wrapped in a div; the others are inline content and get a span. Both use
// display:contents so the wrapper has no box and the layout is unchanged.
func wrapL10n(slot, value string, on bool) string {
	if !on {
		return value
	}
	el := "span"
	if slot == "steps" {
		el = "div"
	}
	return `<` + el + ` data-l10n="` + slot + `" style="display:contents">` + value + `</` + el + `>`
}

// autoDict builds the JSON dictionary for auto mode: every supported language except
// the English base, each entry carrying only the slots that are actually swappable.
//
// Operator overrides are OMITTED on purpose. A custom heading is the operator's text,
// not a translatable string, so it must survive in every language — leaving it out of
// the dictionary is what makes that true.
func autoDict(o ClickFixOptions) (string, error) {
	type entry map[string]interface{}
	dict := map[string]entry{}

	for _, code := range LocaleKeys() {
		if code == "en" {
			continue
		}
		loc := locales[code]
		th := ThemeFor(o.Brand).localise(loc).merge(o)
		e := entry{
			"steps":     stepsHTML(o.OS, th.StepStyle, loc),
			"copied":    badgeText(th, loc),
			"verifying": loc.Verifying,
			"verified":  loc.Verified,
			"msgs":      th.StatusMsgs,
		}
		// A slot the operator overrode is language-independent: keep it out of the
		// dictionary so the swap leaves their text alone.
		if strings.TrimSpace(o.Title) == "" {
			e["title"] = th.Title
		}
		if strings.TrimSpace(o.Heading) == "" {
			e["heading"] = th.Heading
		}
		if strings.TrimSpace(o.Note) == "" {
			e["subtext"] = th.Note
		}
		if strings.TrimSpace(o.ButtonLabel) == "" {
			e["button"] = th.Button
		}
		if strings.TrimSpace(o.Footer) == "" {
			e["footer"] = th.FooterText
		}
		dict[code] = e
	}

	b, err := json.Marshal(dict)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// l10nAutoJS picks a language from the browser's preference list and rewrites the
// page. It runs in the layout's own script block, before the behaviour code, so the
// strings are already correct when the clipboard primer and the progress handler
// read them.
//
// The match is two-stage: the full tag first ("pt-br" before "pt"), then the primary
// subtag, which is what makes a "de-AT" browser get German rather than the English
// fallback. No match at all leaves the English markup untouched.
const l10nAutoJS = `(function(){
  var L={{l10n_dict}};
  var ls=(navigator.languages&&navigator.languages.length)?navigator.languages:[navigator.language||''];
  var D=null,code='';
  for(var i=0;i<ls.length&&!D;i++){
    var t=String(ls[i]||'').toLowerCase(),p=t.split('-')[0];
    if(L[t]){D=L[t];code=t;}else if(L[p]){D=L[p];code=p;}
  }
  if(!D){return;}
  window.__L=D;
  try{document.documentElement.lang=code;}catch(e){}
  if(D.title){document.title=D.title;}
  var slots={{l10n_slots}};
  for(var j=0;j<slots.length;j++){
    var k=slots[j];
    if(!D[k]){continue;}
    var el=document.querySelector('[data-l10n="'+k+'"]');
    if(el){el.innerHTML=D[k];}
  }
  var b=document.getElementById('btn');
  if(b&&D.button){b.textContent=D.button;}
  var g=document.getElementById('badge');
  if(g&&D.copied){g.textContent=D.copied;}
  if(D.msgs&&D.msgs.length){MSGS=D.msgs;}
})();`

// l10nJS renders the auto-mode script, or "" for a fixed language.
func l10nJS(o ClickFixOptions) (string, error) {
	if normLang(o.Lang) != langAuto {
		return "", nil
	}
	dict, err := autoDict(o)
	if err != nil {
		return "", err
	}
	slots, err := json.Marshal(l10nSlots)
	if err != nil {
		return "", err
	}
	return render(l10nAutoJS, map[string]string{
		"l10n_dict":  dict,
		"l10n_slots": string(slots),
	})
}
