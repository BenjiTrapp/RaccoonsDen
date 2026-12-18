// Command rdprec records a live RDP session to PNG frames while driving input.
//
// It exists to show the viewer working rather than describe it: the frames come
// out of pkg/rdp's own framebuffer, so what is recorded is exactly what the
// protocol decoded — not a screen capture of a browser showing it.
package main

import (
	"flag"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"sync"
	"time"

	"internal/sync-mesh/pkg/rdp"
)

func main() {
	addr := flag.String("target", "127.0.0.1:33389", "RDP host:port")
	user := flag.String("user", "tdc", "username")
	pass := flag.String("pass", "tdc", "password")
	outDir := flag.String("out", "/tmp/rdpframes", "directory for the frames")
	secs := flag.Int("seconds", 24, "how long to record")
	fps := flag.Int("fps", 4, "frames per second to save")
	flag.Parse()

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	c, err := rdp.Dial(rdp.Config{
		Addr: *addr, Username: *user, Password: *pass,
		Width: 1280, Height: 800, Timeout: 25 * time.Second,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "dial:", err)
		os.Exit(1)
	}
	defer c.Close()
	for _, step := range []struct {
		name string
		fn   func() error
	}{
		{"authenticate", c.Authenticate},
		{"connect", c.Connect},
		{"activate", c.Activate},
	} {
		if err := step.fn(); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", step.name, err)
			os.Exit(1)
		}
	}
	w, h := c.DesktopSize()
	fmt.Printf("  session active: %dx%d via %s\n", w, h, *addr)

	if err := c.WaitForPixels(25 * time.Second); err != nil {
		fmt.Fprintln(os.Stderr, "pixels:", err)
		os.Exit(1)
	}

	var wg sync.WaitGroup
	done := make(chan struct{})

	// ── the input script ──
	//
	// Scancodes for the keys that carry no character, Unicode for the ones that
	// do. The Windows key opens the Start menu, which is the least ambiguous way
	// to show that input actually arrives.
	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(3 * time.Second)
		_ = c.Key(91, true, true) // Left Meta
		time.Sleep(90 * time.Millisecond)
		_ = c.Key(91, false, true)

		time.Sleep(3 * time.Second)
		_ = c.Type("notepad", 0)

		time.Sleep(4 * time.Second)
		_ = c.Key(28, true, false) // Enter
		time.Sleep(90 * time.Millisecond)
		_ = c.Key(28, false, false)

		time.Sleep(5 * time.Second)
		_ = c.Type("Raccoon's Den speaks RDP.", 0)
	}()

	// ── the recorder ──
	wg.Add(1)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(time.Second / time.Duration(*fps))
		defer tick.Stop()
		n := 0
		for {
			select {
			case <-done:
				fmt.Printf("  %d frames written to %s\n", n, *outDir)
				return
			case <-tick.C:
			}
			img := c.Framebuffer().ToRGBA()
			f, err := os.Create(filepath.Join(*outDir, fmt.Sprintf("f%04d.png", n)))
			if err != nil {
				return
			}
			_ = png.Encode(f, img)
			_ = f.Close()
			n++
		}
	}()

	// Pump until the clock runs out. The loop is the main goroutine because a
	// read is where the session spends its life.
	deadline := time.Now().Add(time.Duration(*secs) * time.Second)
	for time.Now().Before(deadline) {
		if err := c.PumpOnce(); err != nil {
			fmt.Fprintln(os.Stderr, "pump:", err)
			break
		}
	}
	close(done)
	wg.Wait()

	gen, rects, bytesIn := c.Framebuffer().Stats()
	fmt.Printf("  %d updates, %d rectangles, %d compressed bytes\n", gen, rects, bytesIn)

	// Both of these are silent-wrongness detectors, so they are printed even
	// when they are zero: "0" is a measurement, a missing line is not.
	st, sp := rdp.DecodeShortfalls()
	fmt.Printf("  incomplete tiles: %d (%d pixels unpainted)\n", st, sp)
	fmt.Printf("  ignored drawing-order updates: %d\n", rdp.IgnoredOrderUpdates())
}
