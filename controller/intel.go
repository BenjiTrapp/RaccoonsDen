package main

// Terminal surface for the intel corpus — the same operations the Recon card's
// 📡 Intel Feeds tab performs, through the same pkg/intelfeed, so the two cannot
// disagree about what is in the corpus or what a refresh did.

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/intelfeed"
	"internal/sync-mesh/pkg/tui"
)

func runIntelOp(args []string) (string, error) {
	db, err := openIntel()
	if err != nil {
		return "", err
	}
	if len(args) == 0 {
		return intelOverview(db)
	}
	switch strings.ToLower(args[0]) {
	case "refresh":
		return intelDoRefresh(db, args[1:])
	case "alerts":
		return intelShowAlerts(db, args[1:])
	case "feeds":
		return intelShowFeeds(db)
	case "watch":
		return intelWatch(db, args[1:])
	case "unwatch":
		return intelUnwatch(db, args[1:])
	case "add":
		return intelAddSource(db, args[1:])
	case "prune":
		return intelPrune(db, args[1:])
	default:
		return "", fmt.Errorf("unknown subcommand %q — have: refresh, alerts, feeds, watch, "+
			"unwatch, add, prune", args[0])
	}
}

func intelOverview(db *intelfeed.DB) (string, error) {
	s, err := db.Stats()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n  %s📡 threat-intel corpus%s\n", tui.Bold+tui.BrightWhite, tui.Reset)
	fmt.Fprintf(&b, "    %s%s%s\n", tui.Gray, s.Path, tui.Reset)
	fmt.Fprintf(&b, "    %s%d feeds%s (%d enabled) · %s%d items%s · %d keywords · %s%d open alerts%s of %d\n",
		tui.BrightWhite, s.Feeds, tui.Reset, s.FeedsEnabled,
		tui.BrightWhite, s.Items, tui.Reset, s.Keywords,
		tui.BrightGreen, s.AlertsOpen, tui.Reset, s.Alerts)
	if !s.NewestItem.IsZero() {
		fmt.Fprintf(&b, "    %snewest item first seen %s ago%s\n", tui.Gray,
			time.Since(s.NewestItem).Round(time.Minute), tui.Reset)
	}
	if sock := strings.TrimSpace(os.Getenv("RD_INTEL_SOCKS")); sock != "" {
		fmt.Fprintf(&b, "    %sfetching via SOCKS5 %s%s\n", tui.BrightGreen, sock, tui.Reset)
	} else {
		fmt.Fprintf(&b, "    %sfetching DIRECT from this host — set RD_INTEL_SOCKS to route it\n", tui.Yellow)
		fmt.Fprintf(&b, "    through a mesh exit or your own Tor instead%s\n", tui.Reset)
	}
	fmt.Fprintf(&b, "\n    %sMatching is LOCAL: the watch list never leaves this machine. It IS\n", tui.Gray)
	fmt.Fprintf(&b, "    stored, so the corpus is encrypted under its own key (intelfeed/v1) —\n")
	fmt.Fprintf(&b, "    the feed content is public, a watch list is not.%s\n", tui.Reset)
	fmt.Fprintf(&b, "\n    %sintel refresh [feed-id] · alerts [--all] · feeds · watch <term> [--crit c]\n", tui.Gray)
	fmt.Fprintf(&b, "    intel unwatch <term> · add <name> <url> [category] · prune [days]%s\n", tui.Reset)
	return b.String(), nil
}

func intelDoRefresh(db *intelfeed.DB, args []string) (string, error) {
	only := ""
	if len(args) > 0 {
		only = args[0]
	}
	client, err := intelfeed.NewClient(strings.TrimSpace(os.Getenv("RD_INTEL_SOCKS")), 25*time.Second)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	sum, err := intelfeed.Refresh(ctx, db, client, intelfeed.RefreshOpts{Only: only})
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n  %srefreshed in %s%s — %d fetched, %d unchanged, %s%d failed%s\n",
		tui.Bold+tui.BrightWhite, sum.Took, tui.Reset, sum.Fetched, sum.NotMod,
		map[bool]string{true: tui.Yellow, false: tui.Gray}[sum.Failed > 0], sum.Failed, tui.Reset)
	fmt.Fprintf(&b, "  %s%d new items · %d new alerts%s\n\n",
		tui.BrightGreen, sum.NewItems, sum.NewAlerts, tui.Reset)
	for _, r := range sum.Results {
		mark, col := "ok  ", tui.Gray
		if r.Status != "ok" {
			mark, col = "FAIL", tui.Yellow
		}
		fmt.Fprintf(&b, "    %s%s %-42s %4d parsed  %s%s\n", col, mark,
			intelTrunc(r.Feed.Name, 42), r.Parsed, r.Status, tui.Reset)
	}
	for _, w := range sum.Warnings {
		fmt.Fprintf(&b, "    %s! %s%s\n", tui.Yellow, w, tui.Reset)
	}
	return b.String(), nil
}

func intelShowAlerts(db *intelfeed.DB, args []string) (string, error) {
	openOnly := true
	for _, a := range args {
		if a == "--all" {
			openOnly = false
		}
	}
	alerts, err := db.Alerts(openOnly, 60)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if len(alerts) == 0 {
		fmt.Fprintf(&b, "\n  %sNo%s alerts. Either nothing in the corpus hit the watch list, or the\n",
			tui.Gray, tui.Reset)
		fmt.Fprintf(&b, "  %scorpus is empty — `intel refresh` fetches.%s\n", tui.Gray, tui.Reset)
		return b.String(), nil
	}
	fmt.Fprintf(&b, "\n  %s%d alert(s)%s\n\n", tui.Bold+tui.BrightWhite, len(alerts), tui.Reset)
	for _, a := range alerts {
		col := tui.Gray
		switch a.Crit {
		case intelfeed.CritCritical:
			col = tui.BrightRed
		case intelfeed.CritHigh:
			col = tui.Yellow
		case intelfeed.CritMedium:
			col = tui.BrightCyan
		}
		ack := ""
		if a.Acked {
			ack = tui.Gray + " [acked]" + tui.Reset
		}
		fmt.Fprintf(&b, "    %s%-8s%s %s%s%s%s\n", col, strings.ToUpper(string(a.Crit)), tui.Reset,
			tui.BrightWhite, intelTrunc(a.ItemTitle, 78), tui.Reset, ack)
		fmt.Fprintf(&b, "             %smatched %q in the %s · %s · %s ago%s\n", tui.Gray,
			a.Term, a.Where, a.FeedName, time.Since(a.Created).Round(time.Minute), tui.Reset)
		if a.ItemLink != "" {
			fmt.Fprintf(&b, "             %s%s%s\n", tui.Gray, a.ItemLink, tui.Reset)
		}
	}
	return b.String(), nil
}

func intelShowFeeds(db *intelfeed.DB) (string, error) {
	feeds, err := db.Feeds()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n  %s%d source(s)%s — a disabled one is not fetched at all\n\n",
		tui.Bold+tui.BrightWhite, len(feeds), tui.Reset)
	for _, f := range feeds {
		on, col := "on ", tui.BrightGreen
		if !f.Enabled {
			on, col = "off", tui.Gray
		}
		status := f.LastStatus
		if status == "" {
			status = "never fetched"
		}
		fmt.Fprintf(&b, "    %s%s%s %-40s %-9s %5d items  %s%s%s\n", col, on, tui.Reset,
			intelTrunc(f.Name, 40), intelTrunc(f.Category, 9), f.ItemCount, tui.Gray, status, tui.Reset)
		fmt.Fprintf(&b, "        %s%s  (%s)%s\n", tui.Gray, f.URL, f.ID[:8], tui.Reset)
	}
	return b.String(), nil
}

func intelWatch(db *intelfeed.DB, args []string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("usage: intel watch <term> [--crit critical|high|medium|low] " +
			"[--regex] [--substring]  — a literal term is matched WHOLE-WORD by default, " +
			"because \"AD\" should not match GRADUAL, READ or ADFS")
	}
	k := intelfeed.Keyword{Crit: intelfeed.CritHigh, WholeWord: true, Enabled: true}
	var terms []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--crit":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--crit needs a value")
			}
			i++
			k.Crit = intelfeed.Criticality(strings.ToLower(args[i]))
			if !k.Crit.Valid() {
				return "", fmt.Errorf("criticality must be critical, high, medium or low")
			}
		case "--regex":
			k.Regex, k.WholeWord = true, false
		case "--substring":
			k.WholeWord = false
		case "--note":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--note needs text")
			}
			i++
			k.Note = args[i]
		default:
			terms = append(terms, args[i])
		}
	}
	k.Term = strings.Join(terms, " ")
	if strings.TrimSpace(k.Term) == "" {
		return "", fmt.Errorf("no term given")
	}
	if err := db.UpsertKeyword(k); err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n  watching %s%q%s at %s%s%s", tui.BrightWhite, k.Term, tui.Reset,
		tui.Yellow, k.Crit, tui.Reset)
	if k.Regex {
		fmt.Fprintf(&b, " %s(regex)%s", tui.Gray, tui.Reset)
	} else if !k.WholeWord {
		fmt.Fprintf(&b, " %s(substring — expect false positives)%s", tui.Gray, tui.Reset)
	}
	fmt.Fprintf(&b, "\n  %sThis matches items fetched FROM NOW ON. The existing corpus is not\n", tui.Gray)
	fmt.Fprintf(&b, "  re-scanned, so a new term shows nothing until the next refresh.%s\n", tui.Reset)
	return b.String(), nil
}

func intelUnwatch(db *intelfeed.DB, args []string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("usage: intel unwatch <term>")
	}
	term := strings.Join(args, " ")
	kws, err := db.Keywords()
	if err != nil {
		return "", err
	}
	for _, k := range kws {
		if strings.EqualFold(k.Term, term) {
			if err := db.DeleteKeyword(k.ID); err != nil {
				return "", err
			}
			return fmt.Sprintf("\n  stopped watching %q. Alerts it already produced stay — "+
				"they are a record of what was seen.\n", k.Term), nil
		}
	}
	return "", fmt.Errorf("no keyword %q — `intel` lists the watch list", term)
}

func intelAddSource(db *intelfeed.DB, args []string) (string, error) {
	if len(args) < 2 {
		return "", fmt.Errorf("usage: intel add <name> <url> [category]  — RSS, Atom or JSON; " +
			"the format is sniffed from the body, not from the extension")
	}
	f := intelfeed.Feed{Name: args[0], URL: args[1], Enabled: true}
	if len(args) > 2 {
		f.Category = args[2]
	}
	if err := db.UpsertFeed(f); err != nil {
		return "", err
	}
	return fmt.Sprintf("\n  added %q (%s). `intel refresh %s` fetches just this one.\n",
		f.Name, f.URL, intelfeed.ItemID("feed", f.URL, f.Name)[:8]), nil
}

func intelPrune(db *intelfeed.DB, args []string) (string, error) {
	days := 90
	if len(args) > 0 {
		n, err := strconv.Atoi(args[0])
		if err != nil || n <= 0 {
			return "", fmt.Errorf("prune takes a number of days")
		}
		days = n
	}
	items, alerts, err := db.Prune(time.Duration(days)*24*time.Hour, time.Now())
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("\n  pruned %d item(s) and %d acknowledged alert(s) older than %d days.\n"+
		"  %sUnacknowledged alerts and the items they point at are never pruned: an alert\n"+
		"  nobody has read is the one thing here with work still attached to it.%s\n",
		items, alerts, days, tui.Gray, tui.Reset), nil
}

// intelTrunc shortens on rune boundaries. Named for this file because the
// controller already has a `truncate` in crackcoon.go.
func intelTrunc(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
