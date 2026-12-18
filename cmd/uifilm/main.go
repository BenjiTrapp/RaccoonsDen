// Command uifilm records a short, scripted film of a running operator UI.
//
// WHY THIS EXISTS. cmd/uishot answers "what does this card look like"; it takes
// one frame. A feature that is a WORKFLOW — create a project, press Sync, watch
// generated files appear, open one — cannot be shown that way, and a reviewer
// asked to read five separate PNGs in the right order is doing the tool's job.
//
// It is the same CDP technique as uishot (same client, same device-scale
// factor, same clip handling) with one difference: it captures a frame after
// EVERY step and encodes the sequence as an animated GIF.
//
// WHY A GIF, IN GO. The GIF encoder is in the standard library, so a film can
// be produced on any machine that can build this tree — no ffmpeg, no codec, no
// second toolchain. `-mp4` additionally shells out to ffmpeg when the operator
// wants a real video and has one installed; the GIF is always written, so the
// artifact never depends on that.
//
// WHAT IT IS NOT. It does not launch a browser (uishot's rule, for uishot's
// reason: a tool that silently starts a second browser profile films the wrong
// window). It also does not record a live screen — frames come from
// Page.captureScreenshot, so what is filmed is what the page actually rendered.
//
//	"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
//	  --headless=new --remote-debugging-port=9455 "--remote-allow-origins=*" \
//	  --user-data-dir=/tmp/uifilm about:blank &
//	go run ./cmd/uifilm -port 9455 -url http://127.0.0.1:8690/ \
//	  -clip '#rw-card' -out film.gif \
//	  -js 'rwOpen()' -js 'rwCreate()' -js 'rwSync()'
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"image"
	"image/color/palette"
	"image/draw"
	"image/gif"
	"image/png"
	"os"
	"os/exec"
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

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, "; ") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	port := flag.Int("port", 9455, "CDP debug port of an already-running Chrome")
	url := flag.String("url", "", "page to open")
	out := flag.String("out", "film.gif", "output GIF path")
	clip := flag.String("clip", "", "CSS selector to clip every frame to")
	// 1.5 rather than uishot's 3: a readable still wants the device-scale
	// factor, a 30-frame film wants a file somebody will actually open.
	scale := flag.Float64("scale", 1.5, "device scale factor")
	width := flag.Int("width", 1500, "viewport width in CSS pixels")
	height := flag.Int("height", 1100, "viewport height in CSS pixels")
	pad := flag.Float64("pad", 8, "padding around a clipped region")
	hold := flag.Int("hold", 18, "frame delay in 1/100s (18 ≈ 0.18s per step)")
	last := flag.Int("last", 400, "extra delay on the final frame, in 1/100s")
	settle := flag.Duration("settle", 1200*time.Millisecond, "wait after each step before capturing")
	frameDir := flag.String("frames", "", "also write the raw PNG frames into this directory")
	mp4 := flag.String("mp4", "", "additionally encode an MP4 here (needs ffmpeg on PATH)")
	var steps multiFlag
	flag.Var(&steps, "js", "JS to evaluate; ONE FRAME PER STEP, run in order")
	flag.Parse()

	if *url == "" || len(steps) == 0 {
		fmt.Fprintln(os.Stderr, "uifilm: -url and at least one -js step are required")
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	c := tunnel.NewCDPClient(*port)
	if err := c.Connect(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "uifilm: cannot reach Chrome on port %d: %v\n"+
			"  start one with --remote-debugging-port=%d \"--remote-allow-origins=*\"\n"+
			"  (this tool deliberately does not launch a browser itself)\n", *port, err, *port)
		os.Exit(1)
	}
	defer c.Close()

	if _, err := c.Call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{
		"width": *width, "height": *height, "deviceScaleFactor": *scale, "mobile": false,
	}); err != nil {
		die("viewport", err)
	}
	if err := c.NavigateTo(ctx, *url); err != nil {
		die("navigate", err)
	}
	time.Sleep(4 * time.Second)

	if *frameDir != "" {
		if err := os.MkdirAll(*frameDir, 0o755); err != nil {
			die("frames dir", err)
		}
	}

	var frames []*image.Paletted
	var delays []int
	var bounds image.Rectangle

	for i, js := range steps {
		res, err := c.Execute(ctx, js)
		if err != nil {
			die(fmt.Sprintf("js step %d", i+1), err)
		}
		time.Sleep(*settle)

		raw, err := capture(ctx, c, *clip, *pad)
		if err != nil {
			die(fmt.Sprintf("capture %d", i+1), err)
		}
		if *frameDir != "" {
			name := filepath.Join(*frameDir, fmt.Sprintf("frame-%02d.png", i+1))
			if err := os.WriteFile(name, raw, 0o644); err != nil {
				die("write frame", err)
			}
		}

		img, err := png.Decode(bytes.NewReader(raw))
		if err != nil {
			die("decode frame", err)
		}
		// EVERY FRAME OF A GIF MUST SHARE ONE BOUNDS. The card can change size
		// between steps (the side pane opens, a banner appears), and a frame
		// that is 12px taller than the first silently shifts the whole
		// animation. So the first frame fixes the canvas and later frames are
		// drawn into it — cropped or letterboxed, never rescaled.
		if bounds.Empty() {
			bounds = img.Bounds()
		}
		frames = append(frames, quantize(img, bounds))
		delays = append(delays, *hold)
		fmt.Printf("  frame %2d/%d  %-56s %s\n", i+1, len(steps),
			trunc(js, 56), trunc(res, 40))
	}

	if len(delays) > 0 {
		delays[len(delays)-1] = *last // let a reader finish reading the end
	}

	f, err := os.Create(*out)
	if err != nil {
		die("create gif", err)
	}
	if err := gif.EncodeAll(f, &gif.GIF{Image: frames, Delay: delays, LoopCount: 0}); err != nil {
		f.Close()
		die("encode gif", err)
	}
	if err := f.Close(); err != nil {
		die("close gif", err)
	}
	st, _ := os.Stat(*out)
	fmt.Printf("  wrote %s (%d frames, %.1f MB, %dx%d)\n", *out, len(frames),
		float64(st.Size())/(1<<20), bounds.Dx(), bounds.Dy())

	if *mp4 != "" {
		if err := encodeMP4(*out, *mp4); err != nil {
			// Not fatal: the GIF is the artifact this tool guarantees.
			fmt.Fprintf(os.Stderr, "uifilm: mp4 skipped: %v\n", err)
			return
		}
		st, _ := os.Stat(*mp4)
		fmt.Printf("  wrote %s (%.1f MB)\n", *mp4, float64(st.Size())/(1<<20))
	}
}

// capture takes one screenshot, clipped to a selector when given.
func capture(ctx context.Context, c *tunnel.CDPClient, clip string, pad float64) ([]byte, error) {
	params := map[string]any{"format": "png", "captureBeyondViewport": true}
	if clip != "" {
		raw, err := c.Execute(ctx, selectorRect(clip))
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(raw) == "null" || raw == "" {
			return nil, fmt.Errorf("clip %q matched nothing", clip)
		}
		var r rect
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			return nil, fmt.Errorf("clip parse %q: %w", trunc(raw, 80), err)
		}
		if r.Width < 1 || r.Height < 1 {
			return nil, fmt.Errorf("clip region %+v has no area — the element is hidden", r)
		}
		params["clip"] = map[string]any{
			"x": r.X - pad, "y": r.Y - pad,
			"width": r.Width + 2*pad, "height": r.Height + 2*pad, "scale": 1,
		}
	}
	resp, err := c.Call(ctx, "Page.captureScreenshot", params)
	if err != nil {
		return nil, err
	}
	return decodeShot(resp)
}

// decodeShot reads a Page.captureScreenshot reply. An empty image is refused
// here, where the cause is known; let through, it would fail later as an
// undecodable frame with nothing pointing back at the reply.
func decodeShot(resp json.RawMessage) ([]byte, error) {
	var shot struct{ Data string }
	if err := json.Unmarshal(resp, &shot); err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(shot.Data)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, errors.New("Page.captureScreenshot succeeded but the reply carried no image data")
	}
	return b, nil
}

// quantize converts a frame to the paletted form GIF requires, into a fixed
// canvas. Plan9's 256-colour palette with Floyd–Steinberg dithering keeps the
// console's dark theme and its green accents recognisable; a web-safe palette
// posterises exactly those two.
func quantize(src image.Image, bounds image.Rectangle) *image.Paletted {
	dst := image.NewPaletted(image.Rect(0, 0, bounds.Dx(), bounds.Dy()), palette.Plan9)
	draw.FloydSteinberg.Draw(dst, dst.Bounds(), src, src.Bounds().Min)
	return dst
}

// encodeMP4 shells out to ffmpeg. Optional by design: a demo artifact may use a
// tool the operator happens to have, but the thing this command PROMISES is the
// GIF, which needs nothing.
func encodeMP4(gifPath, mp4Path string) error {
	bin, err := exec.LookPath("ffmpeg")
	if err != nil {
		return fmt.Errorf("ffmpeg not on PATH (the GIF was still written)")
	}
	// yuv420p + an even-dimension pad: H.264 cannot encode odd dimensions, and
	// a clipped card is very often odd by a pixel.
	cmd := exec.Command(bin, "-y", "-i", gifPath,
		"-movflags", "faststart",
		"-pix_fmt", "yuv420p",
		"-vf", "pad=ceil(iw/2)*2:ceil(ih/2)*2",
		mp4Path)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("ffmpeg: %v: %s", err, trunc(string(out), 300))
	}
	return nil
}

func selectorRect(sel string) string {
	return fmt.Sprintf(`(function(){var e;try{e=document.querySelector(%q)}catch(err){return "null"}`+
		`if(!e)return "null";var r=e.getBoundingClientRect();`+
		`return JSON.stringify({x:r.left,y:r.top,width:r.width,height:r.height});})()`, sel)
}

func die(what string, err error) {
	fmt.Fprintf(os.Stderr, "uifilm: %s: %v\n", what, err)
	os.Exit(1)
}

func trunc(s string, n int) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
