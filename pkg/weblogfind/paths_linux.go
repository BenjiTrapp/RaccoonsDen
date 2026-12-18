//go:build linux

package weblogfind

// Linux: where the distributions and the common container images put things.
//
// The split matters because the two major families disagree on both the
// configuration path and the log name: Debian and Ubuntu use
// /etc/apache2/apache2.conf writing to access.log, while RHEL and Fedora use
// /etc/httpd/conf/httpd.conf writing to access_log. A path list covering only
// one is a path list that finds nothing on half the estate.

import "runtime"

func hostOS() string { return runtime.GOOS }

// configLocations are the configuration files to read, as globs.
//
// Ordered so the main file comes before the vhost directories: the main file
// defines the LogFormat nicknames, and a vhost read first would know only the
// label. The scanner follows Include directives anyway, so the directories are
// a fallback for a configuration that does not include them.
func configLocations() []string {
	return []string{
		// Debian / Ubuntu
		"/etc/apache2/apache2.conf",
		"/etc/apache2/sites-enabled/*",
		"/etc/apache2/conf-enabled/*.conf",
		// RHEL / Fedora / Amazon Linux
		"/etc/httpd/conf/httpd.conf",
		"/etc/httpd/conf.d/*.conf",
		"/etc/httpd/sites-enabled/*",
		// SUSE
		"/etc/apache2/httpd.conf",
		"/etc/apache2/vhosts.d/*.conf",
		// Alpine
		"/etc/apache2/httpd.conf",
		// the official httpd container image, and a source build
		"/usr/local/apache2/conf/httpd.conf",
		"/usr/local/apache2/conf/extra/*.conf",
		"/opt/bitnami/apache/conf/httpd.conf",
		"/opt/bitnami/apache/conf/vhosts/*.conf",
		// nginx
		"/etc/nginx/nginx.conf",
		"/etc/nginx/conf.d/*.conf",
		"/etc/nginx/sites-enabled/*",
		"/usr/local/nginx/conf/nginx.conf",
		"/opt/bitnami/nginx/conf/nginx.conf",
		"/opt/bitnami/nginx/conf/server_blocks/*.conf",
		// Caddy
		"/etc/caddy/Caddyfile",
		"/etc/caddy/conf.d/*",
		// Others whose logging directive this scanner understands
		"/etc/lighttpd/lighttpd.conf",
		"/etc/squid/squid.conf",
	}
}

// knownLogPaths is the fallback: files that exist where logs usually live.
func knownLogPaths() []string {
	return []string{
		"/var/log/apache2/*access*",
		"/var/log/apache2/*error*",
		"/var/log/httpd/*access*",
		"/var/log/httpd/*error*",
		"/var/log/nginx/*access*",
		"/var/log/nginx/*error*",
		"/var/log/caddy/*.log",
		"/var/log/lighttpd/*access*",
		"/var/log/squid/access.log",
		"/var/log/traefik/*.log",
		"/var/log/haproxy.log",
		"/var/log/lsws/access.log",
		"/var/log/gitlab/nginx/*access*",
		"/var/log/tomcat*/localhost_access_log*",
		"/var/log/tomcat*/*access*",
		"/usr/local/apache2/logs/*",
		"/usr/local/nginx/logs/*.log",
		"/opt/bitnami/apache/logs/*",
		"/opt/bitnami/nginx/logs/*.log",
		// A container writing to a bind mount, which is where the logs of a
		// containerised server on this host actually are.
		"/var/log/containers/*.log",
		"/srv/*/logs/access*",
		// Application servers that write their own access log
		"/var/log/jenkins/access_log",
		"/var/log/zimbra/*access*",
	}
}

// discoverIIS has nothing to do on Linux.
func discoverIIS() []Candidate { return nil }
