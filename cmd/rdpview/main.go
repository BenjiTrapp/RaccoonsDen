// Command rdpview serves the in-browser RDP viewer.
//
// It exists so the viewer can be driven without the whole console: one binary,
// one port, one real RDP session. The console route uses the same handler.
package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"internal/sync-mesh/pkg/rdpclient"
)

func main() {
	addr := flag.String("target", "", "RDP host:port")
	user := flag.String("user", "", "username")
	pass := flag.String("pass", "", "password (or set RD_RDP_PASS)")
	domain := flag.String("domain", "", "domain, empty for a local account")
	listen := flag.String("listen", "127.0.0.1:8099", "where to serve the viewer")
	w := flag.Int("width", 1280, "desktop width to request")
	h := flag.Int("height", 800, "desktop height to request")
	flag.Parse()

	if *pass == "" {
		*pass = os.Getenv("RD_RDP_PASS")
	}
	if *addr == "" || *user == "" {
		fmt.Fprintln(os.Stderr, "rdpview: -target and -user are required; NLA authenticates "+
			"before any picture exists, so there is nothing to show without them")
		os.Exit(2)
	}

	h2 := rdpclient.NewHandler(rdpclient.Config{
		Addr: *addr, Username: *user, Password: *pass, Domain: *domain,
		Width: uint16(*w), Height: uint16(*h), FrameInterval: 50 * time.Millisecond,
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/", rdpclient.Page())
	mux.HandleFunc("/ws/rdp", h2.ServeWS)

	fmt.Printf("rdpview: http://%s/?addr=%s&user=%s\n", *listen, *addr, *user)
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "rdpview:", err)
		os.Exit(1)
	}
}
