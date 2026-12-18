// Command uishot takes a SHARP screenshot of a running operator UI.
//
// WHY THIS EXISTS. The screenshots in this tree were being produced at the
// browser panel's own 1440×900 with no device-scale factor, and the result is
// unreadable the moment anyone looks at a table or a masked finding — which is
// exactly what a screenshot of this UI is for. bin/shot already did it properly
// (deviceScaleFactor 3) but is hardwired to the demo lab's CDP endpoint on port
// 9333 and to a fixed list of shots.
//
// This is the same technique with the lab assumptions removed: point it at any
// Chrome with --remote-debugging-port, give it a URL, optional JS steps to drive
// the UI, and an optional clip expression for the region worth keeping.
//
// WHAT IT IS NOT. It does not launch a browser, and it does not guess at one.
// Chrome must already be listening, because a tool that silently starts a second
// browser profile is a tool that screenshots the wrong window.
//
//	"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
//	  --headless=new --remote-debugging-port=9444 --user-data-dir=/tmp/uishot about:blank &
//	go run ./cmd/uishot -port 9444 -url http://127.0.0.1:8690/ \
//	  -js 'logxOpenCard()' -clip '#logx-card' -out shot.png
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"internal/sync-mesh/pkg/tunnel"
)

type rect struct {
	X      float64 `json:"x"`
	Y      float64 `json:"y"`
	Width  float64 `json:"width"`
	Height float64 `json:"height"`
}

func main() {
	port := flag.Int("port", 9444, "CDP debug port of an already-running Chrome")
	url := flag.String("url", "", "page to open")
	out := flag.String("out", "shot.png", "output PNG path")
	clip := flag.String("clip", "", "CSS selector to clip to, or a JS expression returning {x,y,width,height}")
	scale := flag.Float64("scale", 3, "device scale factor; 3 is what bin/shot uses")
	width := flag.Int("width", 1500, "viewport width in CSS pixels")
	height := flag.Int("height", 1200, "viewport height in CSS pixels")
	settle := flag.Duration("settle", 2500*time.Millisecond, "wait after the last JS step")
	pad := flag.Float64("pad", 10, "padding around a clipped region, in CSS pixels")
	frames := flag.Int("frames", 1, "capture this many frames from the SAME page (burst mode)")
	interval := flag.Duration("interval", 250*time.Millisecond, "delay between burst frames")
	outDir := flag.String("outdir", "frames", "directory for burst frames")
	var steps multiFlag
	flag.Var(&steps, "js", "JS to evaluate before capturing; repeatable, run in order")
	flag.Parse()

	if *url == "" {
		fmt.Fprintln(os.Stderr, "uishot: -url is required")
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	c := tunnel.NewCDPClient(*port)
	if err := c.Connect(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "uishot: cannot reach Chrome on port %d: %v\n"+
			"  start one with --remote-debugging-port=%d (this tool deliberately does not "+
			"launch a browser itself)\n", *port, err, *port)
		os.Exit(1)
	}
	defer c.Close()

	// THE SCALE FACTOR IS THE WHOLE POINT. Without it the capture is CSS-pixel
	// sized and every glyph in a table is mush.
	if _, err := c.Call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{
		"width": *width, "height": *height, "deviceScaleFactor": *scale, "mobile": false,
	}); err != nil {
		die("viewport", err)
	}
	if err := c.NavigateTo(ctx, *url); err != nil {
		die("navigate", err)
	}
	time.Sleep(4 * time.Second)

	for i, js := range steps {
		res, err := c.Execute(ctx, js)
		if err != nil {
			die(fmt.Sprintf("js step %d", i+1), err)
		}
		fmt.Printf("  step %d: %s\n", i+1, trunc(res, 160))
		time.Sleep(900 * time.Millisecond)
	}
	time.Sleep(*settle)

	params := map[string]any{"format": "png", "captureBeyondViewport": true}
	if *clip != "" {
		// A bare selector is the common case, so ask the BROWSER whether this is
		// one instead of guessing. The guess used to be "contains ( { or ; means
		// JavaScript", and it misfires on ordinary CSS: `details:nth-of-type(2)`,
		// `:not(.x)` and `:has(> img)` were all sent to the JS evaluator, which
		// rejected `#rx-crawl-results` as an undeclared private class field —
		// an error that says nothing about the actual mistake.
		raw, err := c.Execute(ctx, selectorRect(*clip))
		if err != nil {
			die("clip", err)
		}
		if strings.TrimSpace(raw) == notASelector {
			// Not valid CSS, so take the caller at their word: a JS expression
			// that returns a rect (or a JSON string of one).
			if raw, err = c.Execute(ctx, *clip); err != nil {
				die("clip", err)
			}
		}
		if strings.TrimSpace(raw) == "null" || raw == "" {
			die("clip", fmt.Errorf("clip %q matched nothing on the page", *clip))
		}
		var r rect
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			die("clip parse: "+trunc(raw, 120), err)
		}
		if r.Width < 1 || r.Height < 1 {
			die("clip", fmt.Errorf("region %+v has no area — the element is probably hidden", r))
		}
		params["clip"] = map[string]any{
			"x": r.X - *pad, "y": r.Y - *pad,
			"width": r.Width + 2*(*pad), "height": r.Height + 2*(*pad),
			"scale": 1,
		}
	}

	shoot := func(path string) int {
		resp, err := c.Call(ctx, "Page.captureScreenshot", params)
		if err != nil {
			die("capture", err)
		}
		png, err := decodeShot(resp)
		if err != nil {
			die("capture", err)
		}
		if err := os.WriteFile(path, png, 0o644); err != nil {
			die("write", err)
		}
		return len(png)
	}

	// BURST MODE exists so a moving feature can be filmed instead of described.
	//
	// It captures from the SAME page, which is the whole point: calling this
	// command repeatedly would reload the page each time and restart whatever
	// session is being shown — an RDP or VNC viewer would never get past its
	// handshake.
	if *frames > 1 {
		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			die("outdir", err)
		}
		total := 0
		for i := 0; i < *frames; i++ {
			if i > 0 {
				time.Sleep(*interval)
			}
			total += shoot(filepath.Join(*outDir, fmt.Sprintf("f%04d.png", i)))
		}
		fmt.Printf("  wrote %d frames to %s (%d bytes total, scale %.0f)\n",
			*frames, *outDir, total, *scale)
		return
	}

	n := shoot(*out)
	fmt.Printf("  wrote %s (%d bytes, scale %.0f)\n", *out, n, *scale)
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, "; ") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// notASelector is what selectorRect reports when the browser REJECTS the string
// as CSS, which is the only reliable signal that the caller meant JavaScript.
const notASelector = "__uishot_not_a_selector__"

// selectorRect reads an element's rect by CSS selector, returning the sentinel
// when the selector is not valid CSS and the JS string "null" when it is valid
// but matches nothing — two different failures that deserve different messages.
func selectorRect(sel string) string {
	return fmt.Sprintf(`(function(){var e;try{e=document.querySelector(%q)}catch(err){return %q}`+
		`if(!e)return "null";var r=e.getBoundingClientRect();`+
		`return JSON.stringify({x:r.left,y:r.top,width:r.width,height:r.height});})()`,
		sel, notASelector)
}

// decodeShot reads a Page.captureScreenshot reply. An empty image is an error:
// written out, it is a zero-byte file reported as saved, which lets someone say
// they looked at a screen nobody saw, and this tool is how the project checks
// its own UI.
func decodeShot(resp json.RawMessage) ([]byte, error) {
	var shot struct{ Data string }
	if err := json.Unmarshal(resp, &shot); err != nil {
		return nil, fmt.Errorf("decode reply: %w", err)
	}
	png, err := base64.StdEncoding.DecodeString(shot.Data)
	if err != nil {
		return nil, fmt.Errorf("base64: %w", err)
	}
	if len(png) == 0 {
		return nil, errors.New("Page.captureScreenshot succeeded but the reply carried no image data")
	}
	return png, nil
}

func die(what string, err error) {
	fmt.Fprintf(os.Stderr, "uishot: %s: %v\n", what, err)
	os.Exit(1)
}

func trunc(s string, n int) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
