package osint

// Curated site list for username enumeration. This is our OWN selection of
// public profile-URL patterns and detection signatures (functional facts, not
// copied from any GPL data file). Detection is deliberately conservative:
//   - ExistsCode : the HTTP status a present profile returns (default 200).
//   - ExistsText : if set, the body MUST contain this for a positive (a content
//                  signature — the most reliable, FP-resistant signal).
//   - MissingText: if set, the body MUST NOT contain this (a soft-404 marker).
// Sites that only 404 on a missing user need neither text field. Sites known to
// return 200 for everything (SPAs) carry a signature so we do not guess.
//
// One systemic false-positive source is handled centrally in probeSite: a site
// behind a JS bot-wall (Cloudflare "Just a moment", a "Client Challenge"
// interstitial, etc.) answers HTTP 200 with the same challenge body for every
// username. Counting that as a hit is a guaranteed false positive, so such a
// response is treated as INDETERMINATE (recorded, never reported as found) —
// even for status-only sites and for MissingText sites whose marker the
// challenge page happens not to contain.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// errIndeterminate marks a probe whose result cannot be trusted (a bot-wall /
// JS challenge interstitial). It is neither a positive nor a clean negative; the
// hunt counts it separately rather than silently calling it "not present".
var errIndeterminate = errors.New("indeterminate: bot-challenge/interstitial (cannot verify without JS)")

// challengeMarkers are substrings that identify a bot-wall / anti-automation
// interstitial served in place of the real page. Kept lower-cased; the body is
// lower-cased before matching so casing never matters.
var challengeMarkers = []string{
	"client challenge", // AWS WAF / PerimeterX ("<title>Client Challenge</title>")
	"just a moment",    // Cloudflare "Just a moment..." JS challenge
	"attention required! | cloudflare",
	"checking your browser before",  // classic Cloudflare interstitial
	"enable javascript and cookies", // Cloudflare managed challenge
	"needs a human touch",           // Fiverr/PerimeterX human-verification wall
	"verifying you are human",       // Cloudflare Turnstile
	"px-captcha",                    // PerimeterX captcha container
	"/cdn-cgi/challenge-platform",   // Cloudflare challenge asset path
}

// looksLikeChallenge reports whether text is a bot-wall / challenge interstitial
// rather than a real profile or soft-404 page.
func looksLikeChallenge(text string) bool {
	lo := strings.ToLower(text)
	for _, m := range challengeMarkers {
		if strings.Contains(lo, m) {
			return true
		}
	}
	return false
}

type site struct {
	Name        string
	Cat         string // social | dev | gaming | media | crypto | forum | professional
	URL         string // contains a single %s for the username
	ExistsCode  int    // 0 ⇒ 200
	ExistsText  string
	MissingText string
}

// huntSites is intentionally a moderate, high-signal set rather than an
// exhaustive one — reliable detection beats breadth for OPSEC-relevant recon.
var huntSites = []site{
	// ── dev / tech ──
	{Name: "GitHub", Cat: "dev", URL: "https://github.com/%s", MissingText: "Not Found"},
	{Name: "GitLab", Cat: "dev", URL: "https://gitlab.com/%s"},
	{Name: "Bitbucket", Cat: "dev", URL: "https://bitbucket.org/%s/"},
	{Name: "Docker Hub", Cat: "dev", URL: "https://hub.docker.com/u/%s"},
	{Name: "npm", Cat: "dev", URL: "https://www.npmjs.com/~%s"},
	// PyPI removed: pypi.org/user/<name> is served behind a JS "Client Challenge"
	// bot-wall that returns HTTP 200 with an identical body for every username
	// (real or not), so a plain HTTP probe cannot verify a hit — it only ever
	// produced false positives. See the challenge guard in probeSite.
	{Name: "Replit", Cat: "dev", URL: "https://replit.com/@%s"},
	{Name: "Dev.to", Cat: "dev", URL: "https://dev.to/%s"},
	{Name: "Codewars", Cat: "dev", URL: "https://www.codewars.com/users/%s"},
	{Name: "HackerOne", Cat: "dev", URL: "https://hackerone.com/%s", ExistsText: "hackerone.com/"},
	{Name: "Bugcrowd", Cat: "dev", URL: "https://bugcrowd.com/%s"},
	{Name: "Keybase", Cat: "dev", URL: "https://keybase.io/%s"},
	{Name: "Kaggle", Cat: "dev", URL: "https://www.kaggle.com/%s"},

	// ── social ──
	{Name: "Reddit", Cat: "social", URL: "https://www.reddit.com/user/%s"},
	// TikTok is an SPA that returns 200 for every handle; the rehydration JSON
	// embeds "userInfo" only when the profile actually exists (a missing handle
	// returns a status-code object without it). That content signature is what
	// makes the hit real rather than a soft-404.
	{Name: "TikTok", Cat: "social", URL: "https://www.tiktok.com/@%s", ExistsText: "userInfo"},
	{Name: "Telegram", Cat: "social", URL: "https://t.me/%s", ExistsText: "tgme_page_title"},
	{Name: "Mastodon (social)", Cat: "social", URL: "https://mastodon.social/@%s"},
	{Name: "Pinterest", Cat: "social", URL: "https://www.pinterest.com/%s/", MissingText: "User not found"},
	{Name: "Tumblr", Cat: "social", URL: "https://%s.tumblr.com"},
	{Name: "About.me", Cat: "social", URL: "https://about.me/%s"},
	{Name: "Gravatar", Cat: "social", URL: "https://en.gravatar.com/%s"},
	{Name: "Linktree", Cat: "social", URL: "https://linktr.ee/%s", MissingText: "not be found"},
	{Name: "Snapchat", Cat: "social", URL: "https://www.snapchat.com/add/%s"},

	// ── media / creative ──
	{Name: "YouTube", Cat: "media", URL: "https://www.youtube.com/@%s"},
	{Name: "Medium", Cat: "media", URL: "https://medium.com/@%s"},
	{Name: "SoundCloud", Cat: "media", URL: "https://soundcloud.com/%s"},
	{Name: "Vimeo", Cat: "media", URL: "https://vimeo.com/%s"},
	{Name: "Flickr", Cat: "media", URL: "https://www.flickr.com/people/%s"},
	{Name: "Behance", Cat: "media", URL: "https://www.behance.net/%s"},
	{Name: "Dribbble", Cat: "media", URL: "https://dribbble.com/%s"},
	{Name: "DeviantArt", Cat: "media", URL: "https://www.deviantart.com/%s"},
	// Imgur removed: imgur.com/user/<name> returns an identical 200 generic page
	// for real and missing users (no distinguishable signature) → FP-only.
	// Giphy removed: giphy.com/<name> soft-404s with 200 and no reliable marker.
	{Name: "Last.fm", Cat: "media", URL: "https://www.last.fm/user/%s"},
	{Name: "Wattpad", Cat: "media", URL: "https://www.wattpad.com/user/%s"},

	// ── gaming ──
	{Name: "Steam", Cat: "gaming", URL: "https://steamcommunity.com/id/%s", MissingText: "The specified profile could not be found"},
	{Name: "Chess.com", Cat: "gaming", URL: "https://www.chess.com/member/%s"},
	{Name: "Lichess", Cat: "gaming", URL: "https://lichess.org/@/%s"},
	// Twitch removed: m.twitch.tv/<name> and www.twitch.tv/<name> are JS-only SPAs
	// that answer 200 with an identical server-rendered shell for every handle
	// (title is always "Twitch"; the old "twitch.tv" marker appears 44× on real
	// AND missing pages → always matched). Verifying a Twitch channel needs the
	// GQL/Helix API + a client-id, which a plain profile GET cannot do → FP-only.
	{Name: "9GAG", Cat: "gaming", URL: "https://9gag.com/u/%s"},

	// ── professional / commerce ──
	// Trello removed: trello.com/<name> redirects every handle to a generic 200
	// page with an identical <title>Trello</title> → no way to verify a hit.
	{Name: "Fiverr", Cat: "professional", URL: "https://www.fiverr.com/%s"},
	{Name: "Etsy", Cat: "professional", URL: "https://www.etsy.com/shop/%s"},
	{Name: "eBay", Cat: "professional", URL: "https://www.ebay.com/usr/%s"},
	{Name: "Patreon", Cat: "professional", URL: "https://www.patreon.com/%s", ExistsText: "patreon.com"},

	// ── forum / news ──
	{Name: "Hacker News", Cat: "forum", URL: "https://news.ycombinator.com/user?id=%s", MissingText: "No such user."},

	// ── crypto ──
	{Name: "Cash App", Cat: "crypto", URL: "https://cash.app/$%s", MissingText: "Page Not Found"},
}

// probeSite fetches one site's profile URL and applies its detection rule. It
// returns (found, resolvedURL, err); a network error is reported (not counted
// as a negative) so transient failures do not masquerade as "not present".
func probeSite(ctx context.Context, c *http.Client, s site, username string) (bool, string, error) {
	target := fmt.Sprintf(s.URL, url.PathEscape(username))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return false, target, err
	}
	req.Header.Set("User-Agent", httpUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	resp, err := c.Do(req)
	if err != nil {
		return false, target, err
	}
	defer resp.Body.Close()

	code := s.ExistsCode
	if code == 0 {
		code = http.StatusOK
	}
	if resp.StatusCode != code {
		// Drain a little so the connection can be reused, then negative.
		io.CopyN(io.Discard, resp.Body, 2048)
		return false, target, nil
	}
	// Status-only site: still read a small chunk so a 200 bot-wall interstitial
	// (which answers 200 for every username) cannot masquerade as a hit.
	if s.ExistsText == "" && s.MissingText == "" {
		chunk, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
		if looksLikeChallenge(string(chunk)) {
			return false, target, errIndeterminate
		}
		return true, target, nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	text := string(body)
	// A challenge page contains neither the real profile signature nor the
	// soft-404 marker, so guard before applying either rule.
	if looksLikeChallenge(text) {
		return false, target, errIndeterminate
	}
	if s.ExistsText != "" && !strings.Contains(text, s.ExistsText) {
		return false, target, nil
	}
	if s.MissingText != "" && strings.Contains(text, s.MissingText) {
		return false, target, nil
	}
	return true, target, nil
}
