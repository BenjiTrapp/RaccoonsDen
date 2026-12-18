// overlay-drive — type a credential into a browser-hook overlay the way a victim would,
// over CDP, so the one claim that matters ("what the victim types comes back") is verified
// in a real browser instead of asserted.
//
// WHY CDP AND NOT PAGE SCRIPT. The overlay mounts in a shadow root opened with
// `mode:"closed"`, so `host.shadowRoot` is null and page script — including the hook's own
// `eval` module — cannot reach inside. That is the point of choosing closed: a defensive
// page cannot read the overlay back out. The browser itself can, through the DOM domain,
// which is the asymmetry this program relies on.
//
// Two traps are encoded here, both found the hard way:
//
//  1. `DOM.querySelectorAll` does NOT cross a shadow boundary, and
//     `DOM.getDocument(pierce:true)` does not help — the root has to be taken from
//     `DOM.describeNode(...).shadowRoots` and queried from there.
//  2. the FIRST button in the shadow tree is the hidden Enter-submit inside the live
//     form. It has no box model and cannot be clicked, so the visible call-to-action has
//     to be selected by class.
//
// It runs INSIDE the victim container (Chromium binds its debug port to loopback and
// ignores --remote-debugging-address), which is why it is cross-compiled and copied in.
//
// Output is one `key=value` line per fact, for a shell harness to grep.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"internal/sync-mesh/pkg/tunnel"
)

func main() {
	port := flag.Int("port", 9222, "CDP debug port on loopback")
	user := flag.String("user", "a.cheng@northwind.example", "value for non-secret fields")
	pass := flag.String("pass", "Wint3r-2026!", "value for the masked field")
	submit := flag.String("submit", "click", "how to submit: click | enter | none")
	hostID := flag.String("host", "__rdov", "id of the overlay host element")
	probe := flag.Bool("probe", false, "only connect and run one Runtime.evaluate — the code path behind `iwa exec`")
	navigate := flag.String("navigate", "", "navigate the page here and wait for it to load, then exit")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	c := tunnel.NewCDPClient(*port)
	if err := c.Connect(ctx); err != nil {
		fail("connect: %v", err)
	}
	defer c.Close()

	// -navigate drives the victim's own browser to another page. The demo needs it for the
	// watering-hole sequence: sign in first (so the session cookie exists), THEN read the
	// compromised news site — which is where the hook is. Doing it in one profile matters,
	// because a second profile would have no cookie and the session-riding half of the
	// demo would be theatre.
	if *navigate != "" {
		if _, err := c.Call(ctx, "Page.enable", map[string]any{}); err != nil {
			fail("Page.enable: %v", err)
		}
		if _, err := c.Call(ctx, "Page.navigate", map[string]any{"url": *navigate}); err != nil {
			fail("Page.navigate: %v", err)
		}
		// No load event to wait on without the event plumbing, so this polls the document
		// URL instead — cruder, and enough for a demo step that is followed by a sleep.
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(400 * time.Millisecond)
			if u, err := c.Execute(ctx, "location.href"); err == nil && strings.Contains(u, strings.TrimPrefix(*navigate, "http://")) {
				fmt.Printf("navigated=%s\n", strings.TrimSpace(u))
				return
			}
		}
		fail("the page did not reach %s within 15s", *navigate)
	}

	// -probe exercises exactly what `iwa exec` does: Connect (the WebSocket upgrade that
	// Chrome 111+ refuses without --remote-allow-origins) plus one Runtime.evaluate. Worth
	// its own mode, because the harness used to check only the /json/* HTTP endpoints and
	// therefore never dialled the socket at all.
	if *probe {
		ua, err := c.Execute(ctx, "navigator.userAgent")
		if err != nil {
			fail("Runtime.evaluate: %v", err)
		}
		fmt.Printf("probe_ua=%s\n", strings.TrimSpace(ua))
		return
	}

	if _, err := c.Call(ctx, "DOM.enable", map[string]any{}); err != nil {
		fail("DOM.enable: %v", err)
	}

	root := nodeID(call(ctx, c, "DOM.getDocument", map[string]any{"depth": -1, "pierce": true}), "root")
	if root == 0 {
		fail("no document root")
	}

	host := queryOne(ctx, c, root, "#"+*hostID)
	if host == 0 {
		fmt.Println("overlay=absent")
		os.Exit(2)
	}
	fmt.Println("overlay=present")

	// The closed shadow root, through the only door that opens it.
	var desc struct {
		Node struct {
			ShadowRoots []struct {
				NodeID         int64  `json:"nodeId"`
				ShadowRootType string `json:"shadowRootType"`
			} `json:"shadowRoots"`
		} `json:"node"`
	}
	unmarshal(call(ctx, c, "DOM.describeNode", map[string]any{
		"nodeId": host, "depth": -1, "pierce": true}), &desc)
	if len(desc.Node.ShadowRoots) == 0 {
		fail("no shadow root under #%s — CDP could not pierce it", *hostID)
	}
	shadow := desc.Node.ShadowRoots[0].NodeID
	fmt.Printf("shadow_root_type=%s\n", desc.Node.ShadowRoots[0].ShadowRootType)

	var all struct {
		NodeIDs []int64 `json:"nodeIds"`
	}
	unmarshal(call(ctx, c, "DOM.querySelectorAll", map[string]any{
		"nodeId": shadow, "selector": "input"}), &all)
	fmt.Printf("inputs=%d\n", len(all.NodeIDs))

	typed, masked := 0, 0
	for _, id := range all.NodeIDs {
		attrs := attributes(ctx, c, id)
		typ := attrs["type"]
		if typ == "" {
			typ = "text"
		}
		if typ == "hidden" || typ == "checkbox" || typ == "radio" {
			continue
		}
		value := *user
		if typ == "password" {
			value = *pass
			masked++
		}
		call(ctx, c, "DOM.focus", map[string]any{"nodeId": id})
		call(ctx, c, "Input.insertText", map[string]any{"text": value})
		typed++
		fmt.Printf("typed_field=%s:%s\n", firstNonEmpty(attrs["name"], typ), typ)
	}
	fmt.Printf("typed=%d masked=%d\n", typed, masked)

	switch *submit {
	case "click":
		// .lp-btn, not "button": the first button is the hidden Enter-submit, which has no
		// box model.
		btn := queryOne(ctx, c, shadow, ".lp-btn")
		if btn == 0 {
			fail("no .lp-btn in the overlay")
		}
		var box struct {
			Model struct {
				Content []float64 `json:"content"`
			} `json:"model"`
		}
		unmarshal(call(ctx, c, "DOM.getBoxModel", map[string]any{"nodeId": btn}), &box)
		if len(box.Model.Content) < 6 {
			fail("the call-to-action has no box model (is it display:none?)")
		}
		x := (box.Model.Content[0] + box.Model.Content[2]) / 2
		y := (box.Model.Content[1] + box.Model.Content[5]) / 2
		for _, t := range []string{"mousePressed", "mouseReleased"} {
			call(ctx, c, "Input.dispatchMouseEvent", map[string]any{
				"type": t, "x": x, "y": y, "button": "left", "clickCount": 1})
		}
		fmt.Printf("submitted=click at=%.0f,%.0f\n", x, y)
	case "enter":
		pw := queryOne(ctx, c, shadow, "input[type=password]")
		if pw == 0 {
			fail("no masked input to press Enter in")
		}
		call(ctx, c, "DOM.focus", map[string]any{"nodeId": pw})
		for _, t := range []string{"keyDown", "char", "keyUp"} {
			call(ctx, c, "Input.dispatchKeyEvent", map[string]any{
				"type": t, "key": "Enter", "code": "Enter", "text": "\r",
				"windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13})
		}
		fmt.Println("submitted=enter")
	default:
		fmt.Println("submitted=none")
	}

	// Give the next beacon a moment to carry it out.
	time.Sleep(1500 * time.Millisecond)
	fmt.Println("done=1")
}

func call(ctx context.Context, c *tunnel.CDPClient, method string, params any) json.RawMessage {
	res, err := c.Call(ctx, method, params)
	if err != nil {
		fail("%s: %v", method, err)
	}
	return res
}

func nodeID(raw json.RawMessage, key string) int64 {
	var m map[string]struct {
		NodeID int64 `json:"nodeId"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return 0
	}
	return m[key].NodeID
}

func queryOne(ctx context.Context, c *tunnel.CDPClient, parent int64, selector string) int64 {
	var r struct {
		NodeID int64 `json:"nodeId"`
	}
	unmarshal(call(ctx, c, "DOM.querySelector", map[string]any{
		"nodeId": parent, "selector": selector}), &r)
	return r.NodeID
}

// attributes flattens CDP's [name, value, name, value, …] attribute array.
func attributes(ctx context.Context, c *tunnel.CDPClient, id int64) map[string]string {
	var d struct {
		Node struct {
			Attributes []string `json:"attributes"`
		} `json:"node"`
	}
	unmarshal(call(ctx, c, "DOM.describeNode", map[string]any{"nodeId": id}), &d)
	out := map[string]string{}
	for i := 0; i+1 < len(d.Node.Attributes); i += 2 {
		out[strings.ToLower(d.Node.Attributes[i])] = d.Node.Attributes[i+1]
	}
	return out
}

func unmarshal(raw json.RawMessage, v any) {
	if err := json.Unmarshal(raw, v); err != nil {
		fail("decode CDP result: %v (%s)", err, truncate(string(raw), 120))
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "overlay-drive: "+format+"\n", args...)
	os.Exit(1)
}
