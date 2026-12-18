//go:build !linux && !darwin && !windows

package weblogfind

// Every other platform the toolchain builds for — the BSDs, Solaris, Plan 9.
//
// The configuration scanner and the sampling are entirely portable, so this is
// a path list and nothing more. The BSD entries are real rather than
// placeholders: FreeBSD's ports put Apache under /usr/local/etc/apache24 and
// log to /var/log/httpd-access.log, which matches neither Linux family.

import "runtime"

func hostOS() string { return runtime.GOOS }

func configLocations() []string {
	return []string{
		// FreeBSD / OpenBSD / NetBSD via ports and packages
		"/usr/local/etc/apache24/httpd.conf",
		"/usr/local/etc/apache24/Includes/*.conf",
		"/usr/local/etc/apache22/httpd.conf",
		"/usr/local/etc/nginx/nginx.conf",
		"/usr/local/etc/nginx/conf.d/*.conf",
		"/usr/local/etc/caddy/Caddyfile",
		"/usr/local/etc/squid/squid.conf",
		// OpenBSD's base httpd, whose directive this scanner does not
		// understand — listed so the file is read and its absence recorded.
		"/etc/httpd.conf",
		// Solaris / illumos
		"/etc/apache2/2.4/httpd.conf",
		"/etc/apache2/2.2/httpd.conf",
	}
}

func knownLogPaths() []string {
	return []string{
		"/var/log/httpd-access.log*",
		"/var/log/httpd-error.log*",
		"/var/log/nginx/*access*",
		"/var/log/nginx/*error*",
		"/var/log/apache24/*access*",
		"/var/log/apache2/*access*",
		"/var/log/squid/access.log",
		"/var/www/logs/access.log",
		"/var/apache2/2.4/logs/*",
	}
}

func discoverIIS() []Candidate { return nil }
