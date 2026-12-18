package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/tui"
)

// note is the operator journal (notepad). Entries are authored as Markdown and
// stored in the ACTIVE engagement's notebook (notes/notebook.jsonl); they flow into
// the engagement report. This is distinct from the `notes` command, which annotates
// a selected peer. A note needs an active engagement (Settings ▸ Engagement).
//
//	note                         list notes in the active engagement
//	note <markdown text…>        add a note (Markdown; -t <tag> before the text tags it)
//	note add [-t tag] <text…>    explicit add
//	note edit <id> [-t tag] <text…>  rewrite an existing note (id from `note list`)
//	note shot <image> [caption]  attach a local screenshot file to a new note
func runNoteCommand(args []string) {
	name := getActiveEngagement()
	if name == "" {
		fmt.Println(tui.Warn("No active engagement — pick one in Settings ▸ Engagement (or `kitgen engagement use <name>`) before taking notes"))
		return
	}

	if len(args) == 0 || args[0] == "list" || args[0] == "ls" {
		printNotes(name)
		return
	}

	switch args[0] {
	case "shot", "screenshot", "img":
		rest := args[1:]
		if len(rest) == 0 {
			fmt.Println("Usage: note shot <image-file> [caption…]")
			return
		}
		addScreenshotNote(name, rest[0], strings.Join(rest[1:], " "))
	case "add":
		addTextNote(name, args[1:])
	case "edit":
		editTextNote(name, args[1:])
	default:
		addTextNote(name, args)
	}
}

// editTextNote rewrites an existing note by id. Leading `-t <tag>` / `--tag <tag>`
// pairs (after the id) set the new tag set.
func editTextNote(name string, args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: note edit <id> [-t tag] <markdown text>  (id from `note list`)")
		return
	}
	id := args[0]
	args = args[1:]
	var tags []string
	for len(args) >= 2 && (args[0] == "-t" || args[0] == "--tag") {
		tags = append(tags, args[1])
		args = args[2:]
	}
	text := strings.Join(args, " ")
	if strings.TrimSpace(text) == "" {
		fmt.Println("Usage: note edit <id> [-t tag] <markdown text>")
		return
	}
	n, err := engagement.UpdateNote(name, id, text, tags)
	if err != nil {
		fmt.Println(tui.Err(err.Error()))
		return
	}
	fmt.Println(tui.Ok("note " + n.ID + " updated"))
}

// addTextNote adds a Markdown text note. Leading `-t <tag>` / `--tag <tag>` pairs
// are consumed as tags before the note body.
func addTextNote(name string, args []string) {
	var tags []string
	for len(args) >= 2 && (args[0] == "-t" || args[0] == "--tag") {
		tags = append(tags, args[1])
		args = args[2:]
	}
	text := strings.Join(args, " ")
	if strings.TrimSpace(text) == "" {
		fmt.Println("Usage: note [-t tag] <markdown text>")
		return
	}
	n, err := engagement.AddNote(name, engagement.Note{Text: text, Tags: tags, Operator: operatorName})
	if err != nil {
		fmt.Println(tui.Err(err.Error()))
		return
	}
	fmt.Println(tui.Ok("note added @ " + n.Timestamp))
}

// addScreenshotNote reads a local image file and attaches it to a new note.
func addScreenshotNote(name, file, caption string) {
	data, err := os.ReadFile(file)
	if err != nil {
		fmt.Println(tui.Err("read image: " + err.Error()))
		return
	}
	rel, err := engagement.SaveScreenshot(name, filepath.Base(file), data)
	if err != nil {
		fmt.Println(tui.Err(err.Error()))
		return
	}
	if _, err := engagement.AddNote(name, engagement.Note{Screenshot: rel, Caption: caption, Operator: operatorName}); err != nil {
		fmt.Println(tui.Err(err.Error()))
		return
	}
	fmt.Println(tui.Ok("screenshot attached to " + name + ": " + rel))
}

// printNotes renders the active engagement's notebook to the REPL.
func printNotes(name string) {
	notes, err := engagement.ListNotes(name)
	if err != nil {
		fmt.Println(tui.Err(err.Error()))
		return
	}
	if len(notes) == 0 {
		fmt.Println(tui.Dim + "no notes in engagement " + name + tui.Reset)
		return
	}
	fmt.Printf("%s%d note(s) — engagement %s%s\n", tui.Cyan, len(notes), name, tui.Reset)
	for i, n := range notes {
		tag := ""
		if len(n.Tags) > 0 {
			tag = "  " + tui.Yellow + "#" + strings.Join(n.Tags, " #") + tui.Reset
		}
		idLabel := ""
		if n.ID != "" {
			idLabel = " " + tui.Dim + "(" + n.ID + ")" + tui.Reset
		}
		edited := ""
		if n.Edited != "" {
			edited = " " + tui.Dim + "edited " + n.Edited + tui.Reset
		}
		fmt.Printf("\n%s[%d] %s%s%s%s%s\n", tui.Green, i+1, n.Timestamp, tui.Reset, idLabel, tag, edited)
		if strings.TrimSpace(n.Text) != "" {
			for _, ln := range strings.Split(n.Text, "\n") {
				fmt.Printf("    %s\n", ln)
			}
		}
		if n.Screenshot != "" {
			capt := n.Caption
			if capt == "" {
				capt = "screenshot"
			}
			fmt.Printf("    %s🖼  %s (%s)%s\n", tui.Dim, capt, n.Screenshot, tui.Reset)
		}
	}
}
