package webweapon

// Lure-page wording, per language.
//
// Kept in its own file and its own struct rather than swelling Locale: these are
// PRETEXT strings (a shared document, an expired session, an invoice), which belong to
// a different concern than the window chrome's UI labels, change for different reasons,
// and are the part an operator is most likely to rewrite for a specific engagement.
//
// All eight languages are authored. The alternative — English presets with localised
// window chrome — would produce exactly the mismatch this project keeps calling out: a
// German browser window over an English landing page is a tell, and a worse one than no
// localisation at all, because the inconsistency is what draws the eye.
//
// The file names in the row lists are deliberately plausible-but-generic. A real
// engagement should replace them with names from the target's own vocabulary; that is
// the single highest-value edit an operator can make here, and no generator can guess it.

// LureStrings is one language's pretext wording.
type LureStrings struct {
	Footer string

	DocRows []string

	ShareTitle, ShareNote, ShareBlocked string
	ShareFiles                          []string

	MeetTitle, MeetNote, MeetJoin string
	MeetRows                      []string

	ExpiredTitle, ExpiredNote, ExpiredBtn string

	InvoiceTitle, InvoiceNote, InvoiceBtn string
	InvoiceRows                           []string

	HRTitle, HRDeadline, HRNote, HRBtn, HRHint string

	// Wording for the ported skins (see lure_styles.go): a nav bar, the gated training
	// page, the corporate landing and the split sign-up card.
	NavLinks                    []string
	TrainingTitle, TrainingNote string
	GateTitle, GateNote         string
	WelcomeTitle, WelcomeNote   string
	SignupTitle                 string
	SignupFields                []string

	// Portal pretexts (see lure_portals.go): a VPN/SSO gateway and a guest Wi-Fi captive
	// portal. A terser, more procedural voice than the SaaS presets — which is exactly
	// what makes them believable on an internal host.
	VPNTitle, VPNNote, VPNBtn    string
	WifiTitle, WifiNote, WifiBtn string
	PortalTerms                  string
	PortalFields                 []string
	// PasswordLabel is which of the field labels above is the SECRET one. Declared
	// explicitly per language rather than inferred: the live overlay has to decide
	// whether to render type="password", and a heuristic over eight translations that
	// gets it wrong shows the victim their own password in clear — the loudest possible
	// tell. TestEveryLocaleDeclaresAPasswordLabelItActuallyUses keeps it in step with
	// PortalFields and SignupFields.
	PasswordLabel string

	// Two-step sign-in (the "steps" layout). WHY THIS IS ITS OWN PRETEXT: every
	// major identity provider asks for the account name, then the password on a
	// SECOND screen. A one-page username+password form is the most visible tell
	// left in a Microsoft or Google lure, because the real thing has not looked
	// like that for years.
	//
	// The password FIELD label is PasswordLabel above, not a string here — it has
	// to be the one IsPasswordLabel recognises, or the live overlay renders the
	// victim's password in clear.
	StepTitle, StepAccount, StepNext, StepPwTitle, StepForgot string

	// Supplier-portal pretext (SAP Ariba / Business Network). Its own fields because the
	// page has a shape the other presets do not: a forgot-credentials link row and a
	// "new here?" registration block under a rule.
	SupplierTitle, SupplierSep, SupplierNewTitle string
	SupplierForgot, SupplierNewLinks             []string
}

var lureText = map[string]LureStrings{
	"en": {
		Footer:  "Internal use only · Do not forward",
		DocRows: []string{"Q4-Budget-Review.xlsx|2.4 MB · Shared 2 days ago", "Headcount-Plan-2026.pdf|812 KB · Shared 2 days ago"},

		ShareTitle: "A file was shared with you", ShareNote: "Someone in your organisation shared the following files with your account.",
		ShareBlocked: "The download could not be completed. Sign in to verify access to this file.",
		ShareFiles:   []string{"Vendor-Contract-Final.pdf|1.1 MB", "Payment-Schedule.xlsx|486 KB"},

		MeetTitle: "You have been invited to a meeting", MeetNote: "Sign in with your work account to see the agenda and join.",
		MeetJoin: "Join meeting",
		MeetRows: []string{"Quarterly planning · 45 min|Tomorrow, 10:00", "Organiser|IT Operations"},

		ExpiredTitle: "Your session has expired", ExpiredNote: "For your security you have been signed out. Sign in again to continue where you left off.",
		ExpiredBtn: "Sign in again",

		InvoiceTitle: "Your invoice is ready", InvoiceNote: "The invoice below is due for approval. Sign in to view and approve it.",
		InvoiceBtn: "View invoice",
		InvoiceRows: []string{"Invoice INV-2026-04817|Due in 3 days",
			"Amount|EUR 14,280.00"},

		HRTitle: "Action required: confirm your details", HRDeadline: "Deadline: this Friday. Unconfirmed records are reset to the default selection.",
		HRNote: "The annual review of your personal and benefits data is open. Confirming takes about two minutes.",
		HRBtn:  "Review my details", HRHint: "You will be asked to sign in with your work account.",

		NavLinks:      []string{"Home", "Services", "About", "Contact"},
		TrainingTitle: "Upcoming Security Awareness Training", TrainingNote: "Join the exclusive 1:1 session to sharpen your security skills. Select a slot below to confirm your place.",
		GateTitle: "This training is reserved for enterprise customers", GateNote: "If you received an invitation, please sign in to continue.",
		WelcomeTitle: "Welcome back", WelcomeNote: "Every day we change the world. Sign in with your work account to continue.",
		SignupTitle: "Create account", SignupFields: []string{"Full name", "Work email", "Password"},

		VPNTitle: "Secure access", VPNNote: "Sign in with your corporate account to reach the internal network.", VPNBtn: "Sign in",
		WifiTitle: "Connect to Wi-Fi", WifiNote: "Accept the terms of use and sign in to join the guest network.", WifiBtn: "Connect",
		PortalTerms:   "By continuing you accept the acceptable-use policy. Traffic on this network is logged.",
		PortalFields:  []string{"Username", "Password"},
		PasswordLabel: "Password",
		StepTitle:     "Sign in", StepAccount: "Email or username", StepNext: "Next",
		StepPwTitle: "Enter password", StepForgot: "Forgot password?",

		SupplierTitle: "Supplier login", SupplierSep: "or", SupplierNewTitle: "New to the Business Network?",
		SupplierForgot:   []string{"Forgot username", "Forgot password"},
		SupplierNewLinks: []string{"Register now", "Learn more"},
	},
	"de": {
		Footer:  "Nur für internen Gebrauch · Nicht weiterleiten",
		DocRows: []string{"Q4-Budgetfreigabe.xlsx|2,4 MB · vor 2 Tagen geteilt", "Personalplanung-2026.pdf|812 KB · vor 2 Tagen geteilt"},

		ShareTitle: "Eine Datei wurde mit Ihnen geteilt", ShareNote: "Eine Person in Ihrer Organisation hat die folgenden Dateien für Ihr Konto freigegeben.",
		ShareBlocked: "Der Download konnte nicht abgeschlossen werden. Melden Sie sich an, um den Zugriff auf diese Datei zu bestätigen.",
		ShareFiles:   []string{"Lieferantenvertrag-final.pdf|1,1 MB", "Zahlungsplan.xlsx|486 KB"},

		MeetTitle: "Sie wurden zu einer Besprechung eingeladen", MeetNote: "Melden Sie sich mit Ihrem Geschäftskonto an, um die Agenda zu sehen und teilzunehmen.",
		MeetJoin: "An Besprechung teilnehmen",
		MeetRows: []string{"Quartalsplanung · 45 Min.|Morgen, 10:00", "Organisator|IT-Betrieb"},

		ExpiredTitle: "Ihre Sitzung ist abgelaufen", ExpiredNote: "Zu Ihrer Sicherheit wurden Sie abgemeldet. Melden Sie sich erneut an, um dort fortzufahren, wo Sie aufgehört haben.",
		ExpiredBtn: "Erneut anmelden",

		InvoiceTitle: "Ihre Rechnung liegt vor", InvoiceNote: "Die folgende Rechnung ist zur Freigabe fällig. Melden Sie sich an, um sie anzusehen und freizugeben.",
		InvoiceBtn:  "Rechnung ansehen",
		InvoiceRows: []string{"Rechnung INV-2026-04817|Fällig in 3 Tagen", "Betrag|14.280,00 EUR"},

		HRTitle: "Handlung erforderlich: Daten bestätigen", HRDeadline: "Frist: diesen Freitag. Nicht bestätigte Angaben werden auf die Standardauswahl zurückgesetzt.",
		HRNote: "Die jährliche Überprüfung Ihrer persönlichen Daten und Zusatzleistungen ist geöffnet. Die Bestätigung dauert etwa zwei Minuten.",
		HRBtn:  "Meine Daten prüfen", HRHint: "Sie werden aufgefordert, sich mit Ihrem Geschäftskonto anzumelden.",

		NavLinks:      []string{"Start", "Leistungen", "Über uns", "Kontakt"},
		TrainingTitle: "Anstehende Security-Awareness-Schulung", TrainingNote: "Nehmen Sie an der exklusiven Einzelschulung teil, um Ihre Sicherheitskompetenz zu schärfen. Wählen Sie unten einen Termin, um Ihren Platz zu bestätigen.",
		GateTitle: "Diese Schulung ist Unternehmenskunden vorbehalten", GateNote: "Wenn Sie eine Einladung erhalten haben, melden Sie sich bitte an, um fortzufahren.",
		WelcomeTitle: "Willkommen zurück", WelcomeNote: "Jeden Tag verändern wir die Welt. Melden Sie sich mit Ihrem Geschäftskonto an, um fortzufahren.",
		SignupTitle: "Konto erstellen", SignupFields: []string{"Vollständiger Name", "Geschäftliche E-Mail", "Passwort"},

		VPNTitle: "Gesicherter Zugang", VPNNote: "Melden Sie sich mit Ihrem Unternehmenskonto an, um das interne Netzwerk zu erreichen.", VPNBtn: "Anmelden",
		WifiTitle: "Mit WLAN verbinden", WifiNote: "Akzeptieren Sie die Nutzungsbedingungen und melden Sie sich an, um das Gastnetzwerk zu nutzen.", WifiBtn: "Verbinden",
		PortalTerms:   "Mit dem Fortfahren akzeptieren Sie die Nutzungsrichtlinie. Der Datenverkehr in diesem Netzwerk wird protokolliert.",
		PortalFields:  []string{"Benutzername", "Passwort"},
		PasswordLabel: "Passwort",
		StepTitle:     "Anmelden", StepAccount: "E-Mail oder Benutzername", StepNext: "Weiter",
		StepPwTitle: "Passwort eingeben", StepForgot: "Passwort vergessen?",

		SupplierTitle: "Lieferantenanmeldung", SupplierSep: "oder", SupplierNewTitle: "Neu im Business Network?",
		SupplierForgot:   []string{"Benutzernamen", "Passwort vergessen"},
		SupplierNewLinks: []string{"Jetzt registrieren lassen", "Weitere Informationen"},
	},
	"fr": {
		Footer:  "Usage interne uniquement · Ne pas transférer",
		DocRows: []string{"Revue-budget-T4.xlsx|2,4 Mo · partagé il y a 2 jours", "Plan-effectifs-2026.pdf|812 Ko · partagé il y a 2 jours"},

		ShareTitle: "Un fichier a été partagé avec vous", ShareNote: "Une personne de votre organisation a partagé les fichiers suivants avec votre compte.",
		ShareBlocked: "Le téléchargement n'a pas pu aboutir. Connectez-vous pour vérifier votre accès à ce fichier.",
		ShareFiles:   []string{"Contrat-fournisseur-final.pdf|1,1 Mo", "Echeancier-paiement.xlsx|486 Ko"},

		MeetTitle: "Vous avez été invité à une réunion", MeetNote: "Connectez-vous avec votre compte professionnel pour voir l'ordre du jour et participer.",
		MeetJoin: "Rejoindre la réunion",
		MeetRows: []string{"Planification trimestrielle · 45 min|Demain, 10h00", "Organisateur|Exploitation informatique"},

		ExpiredTitle: "Votre session a expiré", ExpiredNote: "Pour votre sécurité, vous avez été déconnecté. Reconnectez-vous pour reprendre où vous en étiez.",
		ExpiredBtn: "Se reconnecter",

		InvoiceTitle: "Votre facture est disponible", InvoiceNote: "La facture ci-dessous est à approuver. Connectez-vous pour la consulter et l'approuver.",
		InvoiceBtn:  "Consulter la facture",
		InvoiceRows: []string{"Facture INV-2026-04817|À régler dans 3 jours", "Montant|14 280,00 EUR"},

		HRTitle: "Action requise : confirmez vos informations", HRDeadline: "Échéance : ce vendredi. Les dossiers non confirmés seront réinitialisés à la sélection par défaut.",
		HRNote: "La révision annuelle de vos données personnelles et de vos avantages est ouverte. La confirmation prend environ deux minutes.",
		HRBtn:  "Vérifier mes informations", HRHint: "Il vous sera demandé de vous connecter avec votre compte professionnel.",

		NavLinks:      []string{"Accueil", "Services", "À propos", "Contact"},
		TrainingTitle: "Prochaine formation de sensibilisation à la sécurité", TrainingNote: "Participez à la session individuelle exclusive pour renforcer vos compétences en sécurité. Choisissez un créneau ci-dessous pour confirmer votre place.",
		GateTitle: "Cette formation est réservée aux clients entreprise", GateNote: "Si vous avez reçu une invitation, veuillez vous connecter pour continuer.",
		WelcomeTitle: "Bon retour", WelcomeNote: "Chaque jour nous changeons le monde. Connectez-vous avec votre compte professionnel pour continuer.",
		SignupTitle: "Créer un compte", SignupFields: []string{"Nom complet", "E-mail professionnel", "Mot de passe"},

		VPNTitle: "Accès sécurisé", VPNNote: "Connectez-vous avec votre compte d'entreprise pour accéder au réseau interne.", VPNBtn: "Se connecter",
		WifiTitle: "Se connecter au Wi-Fi", WifiNote: "Acceptez les conditions d'utilisation et connectez-vous pour rejoindre le réseau invité.", WifiBtn: "Connecter",
		PortalTerms:   "En continuant, vous acceptez la charte d'utilisation. Le trafic sur ce réseau est journalisé.",
		PortalFields:  []string{"Nom d'utilisateur", "Mot de passe"},
		PasswordLabel: "Mot de passe",
		StepTitle:     "Se connecter", StepAccount: "E-mail ou nom d'utilisateur", StepNext: "Suivant",
		StepPwTitle: "Entrez le mot de passe", StepForgot: "Mot de passe oubli\u00e9 ?",

		SupplierTitle: "Connexion fournisseur", SupplierSep: "ou", SupplierNewTitle: "Nouveau sur le Business Network ?",
		SupplierForgot:   []string{"Identifiant oublié", "Mot de passe oublié"},
		SupplierNewLinks: []string{"S'inscrire maintenant", "En savoir plus"},
	},
	"es": {
		Footer:  "Solo para uso interno · No reenviar",
		DocRows: []string{"Revision-presupuesto-T4.xlsx|2,4 MB · compartido hace 2 días", "Plan-de-plantilla-2026.pdf|812 KB · compartido hace 2 días"},

		ShareTitle: "Se ha compartido un archivo con usted", ShareNote: "Alguien de su organización ha compartido los siguientes archivos con su cuenta.",
		ShareBlocked: "No se pudo completar la descarga. Inicie sesión para verificar su acceso a este archivo.",
		ShareFiles:   []string{"Contrato-proveedor-final.pdf|1,1 MB", "Calendario-de-pagos.xlsx|486 KB"},

		MeetTitle: "Le han invitado a una reunión", MeetNote: "Inicie sesión con su cuenta profesional para ver la agenda y unirse.",
		MeetJoin: "Unirse a la reunión",
		MeetRows: []string{"Planificación trimestral · 45 min|Mañana, 10:00", "Organizador|Operaciones de TI"},

		ExpiredTitle: "Su sesión ha caducado", ExpiredNote: "Por su seguridad se ha cerrado la sesión. Inicie sesión de nuevo para continuar donde lo dejó.",
		ExpiredBtn: "Iniciar sesión de nuevo",

		InvoiceTitle: "Su factura está lista", InvoiceNote: "La siguiente factura está pendiente de aprobación. Inicie sesión para verla y aprobarla.",
		InvoiceBtn:  "Ver factura",
		InvoiceRows: []string{"Factura INV-2026-04817|Vence en 3 días", "Importe|14.280,00 EUR"},

		HRTitle: "Acción necesaria: confirme sus datos", HRDeadline: "Plazo: este viernes. Los registros sin confirmar se restablecerán a la selección predeterminada.",
		HRNote: "La revisión anual de sus datos personales y prestaciones está abierta. Confirmarlos lleva unos dos minutos.",
		HRBtn:  "Revisar mis datos", HRHint: "Se le pedirá que inicie sesión con su cuenta profesional.",

		NavLinks:      []string{"Inicio", "Servicios", "Nosotros", "Contacto"},
		TrainingTitle: "Próxima formación de concienciación en seguridad", TrainingNote: "Participe en la sesión individual exclusiva para mejorar sus competencias de seguridad. Elija abajo una franja horaria para confirmar su plaza.",
		GateTitle: "Esta formación está reservada a clientes corporativos", GateNote: "Si ha recibido una invitación, inicie sesión para continuar.",
		WelcomeTitle: "Bienvenido de nuevo", WelcomeNote: "Cada día cambiamos el mundo. Inicie sesión con su cuenta profesional para continuar.",
		SignupTitle: "Crear cuenta", SignupFields: []string{"Nombre completo", "Correo profesional", "Contraseña"},

		VPNTitle: "Acceso seguro", VPNNote: "Inicie sesión con su cuenta corporativa para acceder a la red interna.", VPNBtn: "Iniciar sesión",
		WifiTitle: "Conectarse a la Wi-Fi", WifiNote: "Acepte las condiciones de uso e inicie sesión para unirse a la red de invitados.", WifiBtn: "Conectar",
		PortalTerms:   "Al continuar acepta la política de uso aceptable. El tráfico de esta red se registra.",
		PortalFields:  []string{"Usuario", "Contraseña"},
		PasswordLabel: "Contraseña",
		StepTitle:     "Iniciar sesi\u00f3n", StepAccount: "Correo electr\u00f3nico o usuario", StepNext: "Siguiente",
		StepPwTitle: "Escriba la contrase\u00f1a", StepForgot: "\u00bfOlvid\u00f3 su contrase\u00f1a?",

		SupplierTitle: "Inicio de sesión de proveedor", SupplierSep: "o", SupplierNewTitle: "¿Nuevo en Business Network?",
		SupplierForgot:   []string{"Olvidé mi usuario", "Olvidé mi contraseña"},
		SupplierNewLinks: []string{"Registrarse ahora", "Más información"},
	},
	"it": {
		Footer:  "Solo per uso interno · Non inoltrare",
		DocRows: []string{"Revisione-budget-Q4.xlsx|2,4 MB · condiviso 2 giorni fa", "Piano-organico-2026.pdf|812 KB · condiviso 2 giorni fa"},

		ShareTitle: "Un file è stato condiviso con te", ShareNote: "Una persona della tua organizzazione ha condiviso i seguenti file con il tuo account.",
		ShareBlocked: "Impossibile completare il download. Accedi per verificare il tuo accesso a questo file.",
		ShareFiles:   []string{"Contratto-fornitore-finale.pdf|1,1 MB", "Piano-dei-pagamenti.xlsx|486 KB"},

		MeetTitle: "Sei stato invitato a una riunione", MeetNote: "Accedi con il tuo account aziendale per vedere l'agenda e partecipare.",
		MeetJoin: "Partecipa alla riunione",
		MeetRows: []string{"Pianificazione trimestrale · 45 min|Domani, 10:00", "Organizzatore|Operazioni IT"},

		ExpiredTitle: "La tua sessione è scaduta", ExpiredNote: "Per la tua sicurezza sei stato disconnesso. Accedi di nuovo per riprendere da dove avevi interrotto.",
		ExpiredBtn: "Accedi di nuovo",

		InvoiceTitle: "La tua fattura è pronta", InvoiceNote: "La fattura seguente è in attesa di approvazione. Accedi per visualizzarla e approvarla.",
		InvoiceBtn:  "Visualizza fattura",
		InvoiceRows: []string{"Fattura INV-2026-04817|Scade tra 3 giorni", "Importo|14.280,00 EUR"},

		HRTitle: "Azione richiesta: conferma i tuoi dati", HRDeadline: "Scadenza: questo venerdì. I dati non confermati verranno reimpostati sulla selezione predefinita.",
		HRNote: "La revisione annuale dei tuoi dati personali e dei benefit è aperta. La conferma richiede circa due minuti.",
		HRBtn:  "Controlla i miei dati", HRHint: "Ti verrà chiesto di accedere con il tuo account aziendale.",

		NavLinks:      []string{"Home", "Servizi", "Chi siamo", "Contatti"},
		TrainingTitle: "Prossima formazione sulla consapevolezza della sicurezza", TrainingNote: "Partecipa alla sessione individuale esclusiva per affinare le tue competenze di sicurezza. Scegli una fascia oraria qui sotto per confermare il posto.",
		GateTitle: "Questa formazione è riservata ai clienti aziendali", GateNote: "Se hai ricevuto un invito, accedi per continuare.",
		WelcomeTitle: "Bentornato", WelcomeNote: "Ogni giorno cambiamo il mondo. Accedi con il tuo account aziendale per continuare.",
		SignupTitle: "Crea account", SignupFields: []string{"Nome e cognome", "E-mail aziendale", "Password"},

		VPNTitle: "Accesso sicuro", VPNNote: "Accedi con il tuo account aziendale per raggiungere la rete interna.", VPNBtn: "Accedi",
		WifiTitle: "Connetti al Wi-Fi", WifiNote: "Accetta le condizioni d'uso e accedi per entrare nella rete ospiti.", WifiBtn: "Connetti",
		PortalTerms:   "Continuando accetti la policy di utilizzo. Il traffico su questa rete viene registrato.",
		PortalFields:  []string{"Nome utente", "Password"},
		PasswordLabel: "Password",
		StepTitle:     "Accedi", StepAccount: "E-mail o nome utente", StepNext: "Avanti",
		StepPwTitle: "Immetti la password", StepForgot: "Password dimenticata?",

		SupplierTitle: "Accesso fornitore", SupplierSep: "o", SupplierNewTitle: "Nuovo su Business Network?",
		SupplierForgot:   []string{"Nome utente dimenticato", "Password dimenticata"},
		SupplierNewLinks: []string{"Registrati ora", "Scopri di più"},
	},
	"nl": {
		Footer:  "Alleen voor intern gebruik · Niet doorsturen",
		DocRows: []string{"Q4-budgetbeoordeling.xlsx|2,4 MB · 2 dagen geleden gedeeld", "Personeelsplan-2026.pdf|812 KB · 2 dagen geleden gedeeld"},

		ShareTitle: "Er is een bestand met u gedeeld", ShareNote: "Iemand in uw organisatie heeft de volgende bestanden met uw account gedeeld.",
		ShareBlocked: "De download kon niet worden voltooid. Log in om uw toegang tot dit bestand te verifiëren.",
		ShareFiles:   []string{"Leverancierscontract-definitief.pdf|1,1 MB", "Betalingsschema.xlsx|486 KB"},

		MeetTitle: "U bent uitgenodigd voor een vergadering", MeetNote: "Log in met uw werkaccount om de agenda te bekijken en deel te nemen.",
		MeetJoin: "Deelnemen aan vergadering",
		MeetRows: []string{"Kwartaalplanning · 45 min|Morgen, 10:00", "Organisator|IT-beheer"},

		ExpiredTitle: "Uw sessie is verlopen", ExpiredNote: "Voor uw veiligheid bent u afgemeld. Log opnieuw in om verder te gaan waar u was gebleven.",
		ExpiredBtn: "Opnieuw inloggen",

		InvoiceTitle: "Uw factuur is gereed", InvoiceNote: "De onderstaande factuur wacht op goedkeuring. Log in om deze te bekijken en goed te keuren.",
		InvoiceBtn:  "Factuur bekijken",
		InvoiceRows: []string{"Factuur INV-2026-04817|Vervalt over 3 dagen", "Bedrag|EUR 14.280,00"},

		HRTitle: "Actie vereist: bevestig uw gegevens", HRDeadline: "Deadline: deze vrijdag. Niet-bevestigde gegevens worden teruggezet naar de standaardkeuze.",
		HRNote: "De jaarlijkse controle van uw persoonlijke gegevens en arbeidsvoorwaarden is geopend. Bevestigen duurt ongeveer twee minuten.",
		HRBtn:  "Mijn gegevens controleren", HRHint: "U wordt gevraagd in te loggen met uw werkaccount.",

		NavLinks:      []string{"Home", "Diensten", "Over ons", "Contact"},
		TrainingTitle: "Aankomende security-awarenesstraining", TrainingNote: "Neem deel aan de exclusieve individuele sessie om uw securitykennis te versterken. Kies hieronder een tijdslot om uw plaats te bevestigen.",
		GateTitle: "Deze training is voorbehouden aan zakelijke klanten", GateNote: "Hebt u een uitnodiging ontvangen? Log in om door te gaan.",
		WelcomeTitle: "Welkom terug", WelcomeNote: "Elke dag veranderen wij de wereld. Log in met uw werkaccount om door te gaan.",
		SignupTitle: "Account aanmaken", SignupFields: []string{"Volledige naam", "Zakelijk e-mailadres", "Wachtwoord"},

		VPNTitle: "Beveiligde toegang", VPNNote: "Log in met uw bedrijfsaccount om het interne netwerk te bereiken.", VPNBtn: "Inloggen",
		WifiTitle: "Verbinden met wifi", WifiNote: "Accepteer de gebruiksvoorwaarden en log in om het gastnetwerk te gebruiken.", WifiBtn: "Verbinden",
		PortalTerms:   "Door verder te gaan accepteert u het gebruiksbeleid. Verkeer op dit netwerk wordt gelogd.",
		PortalFields:  []string{"Gebruikersnaam", "Wachtwoord"},
		PasswordLabel: "Wachtwoord",
		StepTitle:     "Aanmelden", StepAccount: "E-mail of gebruikersnaam", StepNext: "Volgende",
		StepPwTitle: "Voer wachtwoord in", StepForgot: "Wachtwoord vergeten?",

		SupplierTitle: "Leveranciersaanmelding", SupplierSep: "of", SupplierNewTitle: "Nieuw op het Business Network?",
		SupplierForgot:   []string{"Gebruikersnaam vergeten", "Wachtwoord vergeten"},
		SupplierNewLinks: []string{"Nu registreren", "Meer informatie"},
	},
	"pt": {
		Footer:  "Apenas para uso interno · Não encaminhar",
		DocRows: []string{"Revisao-orcamento-T4.xlsx|2,4 MB · partilhado há 2 dias", "Plano-de-efetivos-2026.pdf|812 KB · partilhado há 2 dias"},

		ShareTitle: "Um ficheiro foi partilhado com você", ShareNote: "Alguém da sua organização partilhou os seguintes ficheiros com a sua conta.",
		ShareBlocked: "Não foi possível concluir a transferência. Inicie sessão para verificar o seu acesso a este ficheiro.",
		ShareFiles:   []string{"Contrato-fornecedor-final.pdf|1,1 MB", "Plano-de-pagamentos.xlsx|486 KB"},

		MeetTitle: "Foi convidado para uma reunião", MeetNote: "Inicie sessão com a sua conta profissional para ver a agenda e participar.",
		MeetJoin: "Participar na reunião",
		MeetRows: []string{"Planeamento trimestral · 45 min|Amanhã, 10:00", "Organizador|Operações de TI"},

		ExpiredTitle: "A sua sessão expirou", ExpiredNote: "Para sua segurança, a sessão foi terminada. Inicie sessão novamente para continuar onde ficou.",
		ExpiredBtn: "Iniciar sessão novamente",

		InvoiceTitle: "A sua fatura está pronta", InvoiceNote: "A fatura abaixo aguarda aprovação. Inicie sessão para a consultar e aprovar.",
		InvoiceBtn:  "Consultar fatura",
		InvoiceRows: []string{"Fatura INV-2026-04817|Vence em 3 dias", "Valor|14 280,00 EUR"},

		HRTitle: "Ação necessária: confirme os seus dados", HRDeadline: "Prazo: esta sexta-feira. Os registos não confirmados serão redefinidos para a seleção predefinida.",
		HRNote: "A revisão anual dos seus dados pessoais e benefícios está aberta. A confirmação leva cerca de dois minutos.",
		HRBtn:  "Verificar os meus dados", HRHint: "Será solicitado o início de sessão com a sua conta profissional.",

		NavLinks:      []string{"Início", "Serviços", "Sobre", "Contacto"},
		TrainingTitle: "Próxima formação de sensibilização para a segurança", TrainingNote: "Participe na sessão individual exclusiva para reforçar as suas competências de segurança. Escolha abaixo um horário para confirmar o seu lugar.",
		GateTitle: "Esta formação está reservada a clientes empresariais", GateNote: "Se recebeu um convite, inicie sessão para continuar.",
		WelcomeTitle: "Bem-vindo de volta", WelcomeNote: "Todos os dias mudamos o mundo. Inicie sessão com a sua conta profissional para continuar.",
		SignupTitle: "Criar conta", SignupFields: []string{"Nome completo", "E-mail profissional", "Palavra-passe"},

		VPNTitle: "Acesso seguro", VPNNote: "Inicie sessão com a sua conta empresarial para acessar a rede interna.", VPNBtn: "Iniciar sessão",
		WifiTitle: "Ligar ao Wi-Fi", WifiNote: "Aceite as condições de utilização e inicie sessão para aderir à rede de convidados.", WifiBtn: "Ligar",
		PortalTerms:   "Ao continuar aceita a política de utilização. O tráfego nesta rede é registado.",
		PortalFields:  []string{"Nome de utilizador", "Palavra-passe"},
		PasswordLabel: "Palavra-passe",
		StepTitle:     "Iniciar sess\u00e3o", StepAccount: "E-mail ou nome de utilizador", StepNext: "Seguinte",
		StepPwTitle: "Introduza a palavra-passe", StepForgot: "Esqueceu a palavra-passe?",

		SupplierTitle: "Início de sessão de fornecedor", SupplierSep: "ou", SupplierNewTitle: "Novo na Business Network?",
		SupplierForgot:   []string{"Nome de utilizador esquecido", "Palavra-passe esquecida"},
		SupplierNewLinks: []string{"Registar agora", "Saber mais"},
	},
	"pl": {
		Footer:  "Tylko do użytku wewnętrznego · Nie przekazuj dalej",
		DocRows: []string{"Przeglad-budzetu-Q4.xlsx|2,4 MB · udostępniono 2 dni temu", "Plan-zatrudnienia-2026.pdf|812 KB · udostępniono 2 dni temu"},

		ShareTitle: "Udostępniono Ci plik", ShareNote: "Ktoś z Twojej organizacji udostępnił następujące pliki Twojemu kontu.",
		ShareBlocked: "Nie udało się ukończyć pobierania. Zaloguj się, aby potwierdzić dostęp do tego pliku.",
		ShareFiles:   []string{"Umowa-z-dostawca-final.pdf|1,1 MB", "Harmonogram-platnosci.xlsx|486 KB"},

		MeetTitle: "Zostałeś zaproszony na spotkanie", MeetNote: "Zaloguj się za pomocą konta służbowego, aby zobaczyć agendę i dołączyć.",
		MeetJoin: "Dołącz do spotkania",
		MeetRows: []string{"Planowanie kwartalne · 45 min|Jutro, 10:00", "Organizator|Dział IT"},

		ExpiredTitle: "Twoja sesja wygasła", ExpiredNote: "Dla Twojego bezpieczeństwa zostałeś wylogowany. Zaloguj się ponownie, aby kontynuować.",
		ExpiredBtn: "Zaloguj się ponownie",

		InvoiceTitle: "Twoja faktura jest gotowa", InvoiceNote: "Poniższa faktura oczekuje na zatwierdzenie. Zaloguj się, aby ją wyświetlić i zatwierdzić.",
		InvoiceBtn:  "Wyświetl fakturę",
		InvoiceRows: []string{"Faktura INV-2026-04817|Termin za 3 dni", "Kwota|14 280,00 EUR"},

		HRTitle: "Wymagane działanie: potwierdź swoje dane", HRDeadline: "Termin: ten piątek. Niepotwierdzone dane zostaną przywrócone do wyboru domyślnego.",
		HRNote: "Trwa roczny przegląd Twoich danych osobowych i świadczeń. Potwierdzenie zajmuje około dwóch minut.",
		HRBtn:  "Sprawdź moje dane", HRHint: "Zostaniesz poproszony o zalogowanie się za pomocą konta służbowego.",

		NavLinks:      []string{"Start", "Usługi", "O nas", "Kontakt"},
		TrainingTitle: "Najbliższe szkolenie z bezpieczeństwa", TrainingNote: "Weź udział w ekskluzywnej sesji indywidualnej, aby podnieść swoje kompetencje w zakresie bezpieczeństwa. Wybierz poniżej termin, aby potwierdzić miejsce.",
		GateTitle: "To szkolenie jest zarezerwowane dla klientów korporacyjnych", GateNote: "Jeśli otrzymałeś zaproszenie, zaloguj się, aby kontynuować.",
		WelcomeTitle: "Witaj ponownie", WelcomeNote: "Każdego dnia zmieniamy świat. Zaloguj się za pomocą konta służbowego, aby kontynuować.",
		SignupTitle: "Utwórz konto", SignupFields: []string{"Imię i nazwisko", "Służbowy e-mail", "Hasło"},

		VPNTitle: "Bezpieczny dostęp", VPNNote: "Zaloguj się za pomocą konta firmowego, aby uzyskać dostęp do sieci wewnętrznej.", VPNBtn: "Zaloguj się",
		WifiTitle: "Połącz z Wi-Fi", WifiNote: "Zaakceptuj warunki korzystania i zaloguj się, aby dołączyć do sieci dla gości.", WifiBtn: "Połącz",
		PortalTerms:   "Kontynuując, akceptujesz zasady korzystania. Ruch w tej sieci jest rejestrowany.",
		PortalFields:  []string{"Nazwa użytkownika", "Hasło"},
		PasswordLabel: "Hasło",
		StepTitle:     "Zaloguj si\u0119", StepAccount: "E-mail lub nazwa u\u017cytkownika", StepNext: "Dalej",
		StepPwTitle: "Wprowad\u017a has\u0142o", StepForgot: "Nie pami\u0119tasz has\u0142a?",

		SupplierTitle: "Logowanie dostawcy", SupplierSep: "lub", SupplierNewTitle: "Nowy w Business Network?",
		SupplierForgot:   []string{"Nie pamiętam nazwy użytkownika", "Nie pamiętam hasła"},
		SupplierNewLinks: []string{"Zarejestruj się", "Dowiedz się więcej"},
	},
}

// LureTextFor returns the pretext wording for a language, falling back to English.
func LureTextFor(code string) LureStrings {
	if s, ok := lureText[normLang(code)]; ok {
		return s
	}
	return lureText["en"]
}
