package browserfp

import (
	"hash/fnv"

	utls "github.com/refraction-networking/utls"
)

// Persona represents a coherent, authentic modern browser identity where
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

// DefaultPersonas contains realistic, internally consistent modern (2026/2027) browser profiles.
// Explicitly avoids outdated Win7 / legacy Chrome / impossible OS + Safari Franken-UAs.
var DefaultPersonas = []Persona{
	{
		ID:            "chrome-159-win11",
		Family:        "chrome",
		Platform:      "windows",
		UserAgent:     "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
		SecCHUA:       `"Google Chrome";v="159", "Not-A.Brand";v="8", "Chromium";v="159"`,
		SecCHUAMobile: "?0",
		SecCHUAPlat:   `"Windows"`,
		ClientHelloID: utls.HelloChrome_Auto,
	},
	{
		ID:            "chrome-158-macos",
		Family:        "chrome",
		Platform:      "macos",
		UserAgent:     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
		SecCHUA:       `"Google Chrome";v="158", "Not:A-Brand";v="24", "Chromium";v="158"`,
		SecCHUAMobile: "?0",
		SecCHUAPlat:   `"macOS"`,
		ClientHelloID: utls.HelloChrome_Auto,
	},
	{
		ID:            "chrome-159-android16",
		Family:        "chrome",
		Platform:      "android",
		UserAgent:     "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36",
		SecCHUA:       `"Google Chrome";v="159", "Not-A.Brand";v="8", "Chromium";v="159"`,
		SecCHUAMobile: "?1",
		SecCHUAPlat:   `"Android"`,
		ClientHelloID: utls.HelloChrome_Auto,
	},
	{
		ID:            "safari-27-macos",
		Family:        "safari",
		Platform:      "macos",
		UserAgent:     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.3 Safari/605.1.15",
		ClientHelloID: utls.HelloSafari_Auto,
	},
	{
		ID:            "safari-27-ios",
		Family:        "safari",
		Platform:      "ios",
		UserAgent:     "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.3 Mobile/15E148 Safari/604.1",
		ClientHelloID: utls.HelloSafari_Auto,
	},
	{
		ID:            "firefox-162-win11",
		Family:        "firefox",
		Platform:      "windows",
		UserAgent:     "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0",
		ClientHelloID: utls.HelloFirefox_Auto,
	},
	{
		ID:            "firefox-162-macos",
		Family:        "firefox",
		Platform:      "macos",
		UserAgent:     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:162.0) Gecko/20100101 Firefox/162.0",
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
