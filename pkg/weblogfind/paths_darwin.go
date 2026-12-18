//go:build darwin

package weblogfind

// macOS: the system httpd, and the two Homebrew prefixes.
//
// THE HOMEBREW PREFIX MOVED, and that is the single thing a path list for
// macOS gets wrong. Intel Macs use /usr/local, Apple-silicon Macs use
// /opt/homebrew, and a tool written before 2020 looks only in the first — so
// it finds nothing on any current Mac. Both are here, and both for every
// server, because a machine can carry a Rosetta Homebrew alongside a native
// one.
//
// The system Apache is also still present on every macOS install, disabled by
// default, writing to /var/log/apache2/access_log — note the UNDERSCORE, not
// the Debian-style access.log. An operator who finds that file populated has
// found a web server somebody turned on by hand.

import (
	"os"
	"path/filepath"
	"runtime"
)

func hostOS() string { return runtime.GOOS }

func configLocations() []string {
	locs := []string{
		// The Apache that ships with macOS.
		"/etc/apache2/httpd.conf",
		"/etc/apache2/other/*.conf",
		"/etc/apache2/extra/*.conf",
		// macOS Server, which is gone as a product but whose layout survives
		// on upgraded machines.
		"/Library/Server/Web/Config/apache2/httpd_server_app.conf",
		"/Library/Server/Web/Config/apache2/sites/*.conf",
	}
	// Both Homebrew prefixes, for each server.
	for _, prefix := range []string{"/opt/homebrew", "/usr/local"} {
		locs = append(locs,
			prefix+"/etc/nginx/nginx.conf",
			prefix+"/etc/nginx/servers/*",
			prefix+"/etc/nginx/conf.d/*.conf",
			prefix+"/etc/httpd/httpd.conf",
			prefix+"/etc/httpd/extra/*.conf",
			prefix+"/etc/caddy/Caddyfile",
			prefix+"/etc/squid/squid.conf",
			prefix+"/etc/lighttpd/lighttpd.conf",
		)
	}
	// A developer's project-local configuration, which on a Mac is where the
	// web server being used actually is. Only the home directory's immediate
	// project folders, because walking a developer's whole home directory on a
	// target is both slow and conspicuous.
	if home, err := os.UserHomeDir(); err == nil {
		for _, d := range []string{"Sites", "Projects", "dev", "src", "Developer", "code"} {
			locs = append(locs,
				filepath.Join(home, d, "*", "nginx.conf"),
				filepath.Join(home, d, "*", "docker-compose.yml"),
			)
		}
	}
	return locs
}

func knownLogPaths() []string {
	paths := []string{
		// The system Apache: access_log with an UNDERSCORE, not access.log.
		"/var/log/apache2/*access*",
		"/var/log/apache2/*error*",
		"/Library/Server/Web/Logs/*",
		"/var/log/squid/access.log",
	}
	for _, prefix := range []string{"/opt/homebrew", "/usr/local"} {
		paths = append(paths,
			prefix+"/var/log/nginx/*.log",
			prefix+"/var/log/httpd/*",
			prefix+"/var/log/caddy/*.log",
			prefix+"/var/log/squid/access.log",
			prefix+"/var/log/lighttpd/*access*",
		)
	}
	if home, err := os.UserHomeDir(); err == nil {
		paths = append(paths,
			// Local development servers write here, and on a developer's Mac
			// this is where the interesting application is.
			filepath.Join(home, "Library", "Logs", "*", "*access*"),
			filepath.Join(home, "Library", "Application Support", "Local", "run",
				"*", "logs", "nginx", "*.log"),
		)
	}
	return paths
}

func discoverIIS() []Candidate { return nil }
