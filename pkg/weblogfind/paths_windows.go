//go:build windows

package weblogfind

// Windows: IIS, HTTP.sys, and the Apache and nginx builds people install by
// unzipping them.
//
// IIS DOES NOT HAVE A WELL-KNOWN LOG PATH, which is why this file does more
// work than its Linux and macOS counterparts. C:\inetpub\logs\LogFiles is only
// the DEFAULT: the directory is a configuration setting, it is set per site as
// well as globally, and on any server that was set up with care it has been
// moved off the system volume. So applicationHost.config is read and the
// directories it names are used. That file is the authority, and guessing
// instead of reading it is how a tool misses the logs on exactly the hosts
// whose logs matter.
//
// Within a log directory IIS creates one subdirectory per site —
// W3SVC1, W3SVC2 — and names its files u_exYYMMDD.log for UTC daily rotation
// (u_ex), with other prefixes for the other rotation schedules and for the
// NCSA and IIS native formats. The glob covers all of them.
//
// HTTP.sys is included although it is not an access log. Its error log records
// requests the kernel driver rejected before any site saw them — a bad
// hostname, a timeout, a malformed request — and on a host where the web
// application logs nothing useful it is sometimes the only record that a
// connection happened at all.

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func hostOS() string { return runtime.GOOS }

func systemDrive() string {
	if d := os.Getenv("SystemDrive"); d != "" {
		return d
	}
	return "C:"
}

func windowsDir() string {
	if d := os.Getenv("SystemRoot"); d != "" {
		return d
	}
	return systemDrive() + `\Windows`
}

func configLocations() []string {
	sd := systemDrive()
	return []string{
		// Apache, as unpacked by hand or by a bundle installer.
		sd + `\Apache24\conf\httpd.conf`,
		sd + `\Apache24\conf\extra\*.conf`,
		sd + `\Apache2\conf\httpd.conf`,
		sd + `\Program Files\Apache Group\Apache2\conf\httpd.conf`,
		sd + `\Program Files\Apache Software Foundation\Apache2.4\conf\httpd.conf`,
		sd + `\xampp\apache\conf\httpd.conf`,
		sd + `\xampp\apache\conf\extra\*.conf`,
		sd + `\wamp64\bin\apache\apache*\conf\httpd.conf`,
		sd + `\laragon\etc\apache2\httpd.conf`,
		// nginx for Windows, which is always unpacked rather than installed.
		sd + `\nginx\conf\nginx.conf`,
		sd + `\nginx\conf\conf.d\*.conf`,
		sd + `\tools\nginx\conf\nginx.conf`,
		sd + `\laragon\etc\nginx\nginx.conf`,
		// Caddy.
		sd + `\caddy\Caddyfile`,
		sd + `\ProgramData\Caddy\Caddyfile`,
	}
}

func knownLogPaths() []string {
	sd, win := systemDrive(), windowsDir()
	return []string{
		// IIS at its default location, one directory per site.
		sd + `\inetpub\logs\LogFiles\W3SVC*\*.log`,
		sd + `\inetpub\logs\LogFiles\*.log`,
		// IIS 6 and upgraded machines.
		win + `\System32\LogFiles\W3SVC*\*.log`,
		win + `\system32\LogFiles\W3SVC*\*.log`,
		// Failed Request Tracing, which is XML rather than a log format this
		// package reads, but whose presence tells an operator that detailed
		// tracing is on — and that their own requests may be in it.
		sd + `\inetpub\logs\FailedReqLogFiles\W3SVC*\*.xml`,
		// HTTP.sys: requests the kernel rejected before any site saw them.
		win + `\System32\LogFiles\HTTPERR\httperr*.log`,
		// Apache and nginx.
		sd + `\Apache24\logs\*.log`,
		sd + `\Apache2\logs\*.log`,
		sd + `\Program Files\Apache Group\Apache2\logs\*.log`,
		sd + `\xampp\apache\logs\*.log`,
		sd + `\wamp64\logs\*.log`,
		sd + `\laragon\bin\apache\*\logs\*.log`,
		sd + `\nginx\logs\*.log`,
		sd + `\laragon\bin\nginx\*\logs\*.log`,
		// Exchange's reverse proxy, which logs every externally reachable
		// request to OWA, EWS and ActiveSync. On a mail server this is the
		// most informative access log on the box by a wide margin.
		sd + `\Program Files\Microsoft\Exchange Server\V15\Logging\HttpProxy\*\*.log`,
		sd + `\Program Files\Microsoft\Exchange Server\V15\Logging\Ews\*.log`,
		// SharePoint and other IIS applications that write their own.
		sd + `\Program Files\Common Files\Microsoft Shared\Web Server Extensions\*\LOGS\*.log`,
		// Tomcat on Windows.
		sd + `\Program Files\Apache Software Foundation\Tomcat*\logs\localhost_access_log*`,
	}
}

// ── IIS ──────────────────────────────────────────────────────────────────────

// applicationHost mirrors the fragment of applicationHost.config that says
// where logs go. Only the elements needed are declared: the file is large and
// unmarshalling it whole would couple this to parts of the schema that have
// nothing to do with logging.
type applicationHost struct {
	Sites struct {
		SiteDefaults struct {
			LogFile struct {
				Directory string `xml:"directory,attr"`
				Format    string `xml:"logFormat,attr"`
				Enabled   string `xml:"enabled,attr"`
			} `xml:"logFile"`
		} `xml:"siteDefaults"`
		Site []struct {
			Name string `xml:"name,attr"`
			ID   string `xml:"id,attr"`
			Logs struct {
				Directory string `xml:"directory,attr"`
				Format    string `xml:"logFormat,attr"`
				Enabled   string `xml:"enabled,attr"`
			} `xml:"logFile"`
		} `xml:"site"`
	} `xml:"system.applicationHost>sites"`
}

// discoverIIS reads applicationHost.config and reports the log files in the
// directories it names.
func discoverIIS() []Candidate {
	cfg := filepath.Join(windowsDir(), "System32", "inetsrv", "config",
		"applicationHost.config")
	data, err := os.ReadFile(cfg)
	if err != nil {
		// Not an error worth reporting as a failure: a host without IIS has no
		// such file, and that is the common case.
		return nil
	}
	var ah applicationHost
	if err := xml.Unmarshal(data, &ah); err != nil {
		return []Candidate{{
			Source: SourceIISConfig, FoundIn: cfg, Server: "IIS",
			Why: "applicationHost.config exists but did not parse as XML (" + err.Error() +
				"), so the log directory could not be read from it. The default location is " +
				"being searched instead, which is wrong on any server whose logs were moved " +
				"off the system volume.",
		}}
	}

	var out []Candidate
	add := func(dir, format, enabled, site string) {
		dir = expandWinEnv(strings.TrimSpace(dir))
		if dir == "" {
			return
		}
		c := Candidate{
			Source: SourceIISConfig, FoundIn: cfg, Server: "IIS",
			FormatName: format,
		}
		if strings.EqualFold(enabled, "false") {
			c.Why = "logging is DISABLED for " + site + " in applicationHost.config, so " +
				"whatever is in this directory predates that change — which is itself worth " +
				"knowing: requests to this site leave no record."
		}
		// IIS writes into a per-site subdirectory named W3SVC<id>.
		pattern := filepath.Join(dir, "W3SVC*", "*.log")
		matches, _ := filepath.Glob(pattern)
		if len(matches) == 0 {
			matches, _ = filepath.Glob(filepath.Join(dir, "*.log"))
		}
		if len(matches) == 0 {
			c.Why = strings.TrimSpace(c.Why + " applicationHost.config names " + dir +
				" but there are no .log files under it.")
			out = append(out, c)
			return
		}
		for _, m := range matches {
			cc := c
			cc.Path = m
			if site != "" {
				cc.FormatName = strings.TrimSpace(format)
				cc.Why = strings.TrimSpace(c.Why)
			}
			out = append(out, cc)
		}
	}

	d := ah.Sites.SiteDefaults.LogFile
	if d.Directory == "" {
		// The attribute is absent when the default has never been changed, and
		// the documented default is this.
		d.Directory = `%SystemDrive%\inetpub\logs\LogFiles`
	}
	add(d.Directory, d.Format, d.Enabled, "all sites (siteDefaults)")
	for _, s := range ah.Sites.Site {
		if s.Logs.Directory == "" {
			continue // inherits siteDefaults, already covered
		}
		add(s.Logs.Directory, s.Logs.Format, s.Logs.Enabled, "site "+s.Name)
	}
	return out
}

// expandWinEnv expands the %VAR% form IIS uses in its configuration.
// os.ExpandEnv only understands $VAR, so a path left unexpanded would be
// reported as a literal "%SystemDrive%\inetpub\..." that matches nothing.
func expandWinEnv(s string) string {
	for {
		i := strings.IndexByte(s, '%')
		if i < 0 {
			return s
		}
		j := strings.IndexByte(s[i+1:], '%')
		if j < 0 {
			return s
		}
		name := s[i+1 : i+1+j]
		val := os.Getenv(name)
		if val == "" && strings.EqualFold(name, "SystemDrive") {
			val = systemDrive()
		}
		if val == "" {
			// An unset variable: leave the marker alone rather than producing
			// a path with a hole in it, and stop so this cannot loop.
			return s
		}
		s = s[:i] + val + s[i+1+j+1:]
	}
}
