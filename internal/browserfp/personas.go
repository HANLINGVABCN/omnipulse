package browserfp

import (
	"hash/fnv"

	utls "github.com/refraction-networking/utls"
)

// Persona represents a coherent, authentic 2026 browser identity where
// TLS ClientHello, User-Agent, Platform, and Client Hints all strictly match.
type Persona struct {
	ID            string
	Family        string // chrome | safari | firefox
	Platform      string // windows | macos | android | ios
	UserAgent     string
	SecCHUA       string
	SecCHUAMobile string
	SecCHUAPlat   string
	ClientHelloID utls.ClientHelloID
}

// DefaultPersonas contains realistic, internally consistent modern browser profiles.
// Explicitly avoids outdated Win7 / Chrome 109 / impossible macOS 10.12 + Safari 15.6 Franken-UAs.
var DefaultPersonas = []Persona{
	{
		ID:            "chrome-135-win11",
		Family:        "chrome",
		Platform:      "windows",
		UserAgent:     "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
		SecCHUA:       `"Google Chrome";v="135", "Not-A.Brand";v="8", "Chromium";v="135"`,
		SecCHUAMobile: "?0",
		SecCHUAPlat:   `"Windows"`,
		ClientHelloID: utls.HelloChrome_Auto,
	},
	{
		ID:            "chrome-134-macos15",
		Family:        "chrome",
		Platform:      "macos",
		UserAgent:     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
		SecCHUA:       `"Google Chrome";v="134", "Not:A-Brand";v="24", "Chromium";v="134"`,
		SecCHUAMobile: "?0",
		SecCHUAPlat:   `"macOS"`,
		ClientHelloID: utls.HelloChrome_Auto,
	},
	{
		ID:            "chrome-135-android15",
		Family:        "chrome",
		Platform:      "android",
		UserAgent:     "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Mobile Safari/537.36",
		SecCHUA:       `"Google Chrome";v="135", "Not-A.Brand";v="8", "Chromium";v="135"`,
		SecCHUAMobile: "?1",
		SecCHUAPlat:   `"Android"`,
		ClientHelloID: utls.HelloChrome_Auto,
	},
	{
		ID:            "safari-18-macos15",
		Family:        "safari",
		Platform:      "macos",
		UserAgent:     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15",
		ClientHelloID: utls.HelloSafari_Auto,
	},
	{
		ID:            "safari-18-ios18",
		Family:        "safari",
		Platform:      "ios",
		UserAgent:     "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Mobile/15E148 Safari/604.1",
		ClientHelloID: utls.HelloSafari_Auto,
	},
	{
		ID:            "firefox-136-win11",
		Family:        "firefox",
		Platform:      "windows",
		UserAgent:     "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:136.0) Gecko/20100101 Firefox/136.0",
		ClientHelloID: utls.HelloFirefox_Auto,
	},
	{
		ID:            "firefox-136-macos15",
		Family:        "firefox",
		Platform:      "macos",
		UserAgent:     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:136.0) Gecko/20100101 Firefox/136.0",
		ClientHelloID: utls.HelloFirefox_Auto,
	},
}

// PersonasForProfile deterministically assigns `slots` distinct virtual devices to a profile.
// Each slot keeps its own persistent persona & isolated CookieJar (no cross-device cookie mixing).
func PersonasForProfile(seedKey string, slots int) []Persona {
	if slots <= 0 {
		slots = 3
	}
	if slots > len(DefaultPersonas) {
		slots = len(DefaultPersonas)
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(seedKey))
	base := int(h.Sum32())

	selected := make([]Persona, 0, slots)
	used := make(map[int]bool)
	for i := 0; i < slots; i++ {
		idx := (base + i*3) % len(DefaultPersonas)
		for used[idx] {
			idx = (idx + 1) % len(DefaultPersonas)
		}
		used[idx] = true
		selected = append(selected, DefaultPersonas[idx])
	}
	return selected
}
