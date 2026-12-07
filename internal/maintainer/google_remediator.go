package maintainer

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/egress"
)

// RegionGeo defines authentic regional coordinates, Google hl/gl params, and fallback search keywords
// for Google Geo-Remediation ("送中纠正").
type RegionGeo struct {
	Code     string
	BaseLat  float64
	BaseLon  float64
	HL       string
	GL       string
	Keywords []string
}

var DefaultRegionGeos = map[string]RegionGeo{
	"US": {
		Code: "US", BaseLat: 34.0522, BaseLon: -118.2437, HL: "en", GL: "US",
		Keywords: []string{"los angeles weather today", "california traffic", "us stock market", "nba scores", "local coffee near me", "costco hours", "amazon prime deals"},
	},
	"JP": {
		Code: "JP", BaseLat: 35.6762, BaseLon: 139.6503, HL: "ja", GL: "JP",
		Keywords: []string{"東京 天気", "為替 ドル円", "ヤフー ニュース", "山手線 運行状況", "渋谷 ランチ", "日経平均株価"},
	},
	"TW": {
		Code: "TW", BaseLat: 25.0330, BaseLon: 121.5654, HL: "zh-TW", GL: "TW",
		Keywords: []string{"台北 天氣", "台股 即時", "台灣 新聞", "高鐵 時刻表", "統一發票 中獎號碼", "台北市 美食"},
	},
	"HK": {
		Code: "HK", BaseLat: 22.3193, BaseLon: 114.1694, HL: "zh-HK", GL: "HK",
		Keywords: []string{"香港 天氣", "恒生指數", "港鐵 路線", "香港 新聞", "銅鑼灣 餐廳"},
	},
	"SG": {
		Code: "SG", BaseLat: 1.3521, BaseLon: 103.8198, HL: "en", GL: "SG",
		Keywords: []string{"singapore weather today", "mrt map singapore", "straits times news", "sgd to usd", "orchard road food"},
	},
	"GB": {
		Code: "GB", BaseLat: 51.5072, BaseLon: -0.1276, HL: "en", GL: "GB",
		Keywords: []string{"london weather", "bbc news uk", "premier league table", "tfl tube status", "gbp to usd"},
	},
	"DE": {
		Code: "DE", BaseLat: 50.1109, BaseLon: 8.6821, HL: "de", GL: "DE",
		Keywords: []string{"frankfurt wetter", "tagesschau nachrichten", "bundesliga tabelle", "deutsche bahn fahrplan"},
	},
	"KR": {
		Code: "KR", BaseLat: 37.5665, BaseLon: 126.9780, HL: "ko", GL: "KR",
		Keywords: []string{"서울 날씨", "코스피 지수", "네이버 뉴스", "강남 맛집"},
	},
	"CA": {
		Code: "CA", BaseLat: 43.6532, BaseLon: -79.3832, HL: "en", GL: "CA",
		Keywords: []string{"toronto weather", "cbc news canada", "cad to usd", "nhl standings"},
	},
	"AU": {
		Code: "AU", BaseLat: -33.8688, BaseLon: 151.2093, HL: "en", GL: "AU",
		Keywords: []string{"sydney weather", "abc news australia", "aud to usd", "sydney trains"},
	},
	"FR": {
		Code: "FR", BaseLat: 48.8566, BaseLon: 2.3522, HL: "fr", GL: "FR",
		Keywords: []string{"paris meteo", "le monde actualites", "ratp metro paris"},
	},
	"NL": {
		Code: "NL", BaseLat: 52.3676, BaseLon: 4.9041, HL: "nl", GL: "NL",
		Keywords: []string{"amsterdam weer", "nos nieuws", "ns trein tijden"},
	},
}

func LookupRegionGeo(cc string) RegionGeo {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if cc == "UK" {
		cc = "GB"
	}
	if g, ok := DefaultRegionGeos[cc]; ok {
		return g
	}
	if entry := config.LookupRegionEntry(cc); entry != nil {
		base := DefaultRegionGeos["US"]
		if g, ok := DefaultRegionGeos[entry.CountryCode]; ok {
			base = g
		}
		if entry.Lat != 0 || entry.Lon != 0 {
			base.BaseLat = entry.Lat
			base.BaseLon = entry.Lon
		}
		if entry.HL != "" {
			base.HL = entry.HL
		}
		if entry.GL != "" {
			base.GL = entry.GL
		}
		base.Code = entry.CountryCode
		return base
	}
	return DefaultRegionGeos["US"]
}

// LookupRegionGeoFromConfig resolves state/city-level coordinates & hl/gl from ProfileConfig.Region.
func LookupRegionGeoFromConfig(rc config.RegionConfig) RegionGeo {
	g := LookupRegionGeo(rc.Code)
	if rc.ID != "" {
		if entry := config.LookupRegionEntry(rc.ID); entry != nil {
			if entry.Lat != 0 || entry.Lon != 0 {
				g.BaseLat = entry.Lat
				g.BaseLon = entry.Lon
			}
			if entry.HL != "" {
				g.HL = entry.HL
			}
			if entry.GL != "" {
				g.GL = entry.GL
			}
		}
	}
	if rc.Lat != 0 || rc.Lon != 0 {
		g.BaseLat = rc.Lat
		g.BaseLon = rc.Lon
	}
	return g
}

// TrendsCache dynamically fetches daily Google Trends RSS hot keywords per region
// (cached 12h, with automatic fallback to built-in regional keyword pools).
type TrendsCache struct {
	mu      sync.Mutex
	entries map[string]trendsEntry
}

type trendsEntry struct {
	keywords  []string
	fetchedAt time.Time
}

var globalTrends = &TrendsCache{entries: make(map[string]trendsEntry)}

func (tc *TrendsCache) Keywords(ctx context.Context, cc string, dialer *egress.Dialer, customRSSURL string) []string {
	geo := LookupRegionGeo(cc)

	tc.mu.Lock()
	if e, ok := tc.entries[geo.Code]; ok && time.Since(e.fetchedAt) < 12*time.Hour && len(e.keywords) > 0 {
		cp := append([]string(nil), e.keywords...)
		tc.mu.Unlock()
		return cp
	}
	tc.mu.Unlock()

	rssURL := customRSSURL
	if rssURL == "" {
		rssURL = fmt.Sprintf("https://trends.google.com/trending/rss?geo=%s", geo.GL)
	}
	fetched := fetchTrendsRSS(ctx, rssURL, dialer)
	if len(fetched) >= 5 {
		tc.mu.Lock()
		tc.entries[geo.Code] = trendsEntry{keywords: fetched, fetchedAt: time.Now()}
		tc.mu.Unlock()
		return fetched
	}
	return geo.Keywords
}

type rssDoc struct {
	Channel struct {
		Items []struct {
			Title string `xml:"title"`
		} `xml:"item"`
	} `xml:"channel"`
}

func fetchTrendsRSS(ctx context.Context, rssURL string, dialer *egress.Dialer) []string {
	if dialer == nil {
		return nil
	}
	client := dialer.HTTPClient(8 * time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rssURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != 200 {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil
	}
	var doc rssDoc
	if xml.Unmarshal(data, &doc) != nil {
		return nil
	}
	var out []string
	for _, it := range doc.Channel.Items {
		t := strings.TrimSpace(it.Title)
		if t != "" {
			out = append(out, t)
		}
		if len(out) >= 30 {
			break
		}
	}
	return out
}

// googleAction represents one coherent step in a Google Geo-Remediation ("送中纠正") session.
type googleAction struct {
	Domain string // search | news | maps | eco | nettest
	URL    string
}

func jitterCoord(base float64, delta float64) float64 {
	return base + (rand.Float64()*2-1)*delta
}

// buildGoogleActionPlan constructs a platform-consistent Google geo-remediation sequence:
// - Google Search with daily local hot keywords & hl/gl
// - Google News localized home
// - Google Maps search with jittered regional base coordinates
// - Platform-matched native connectivity probe (Android -> gstatic, iOS/macOS -> captive.apple.com)
// - Desktop Google Eco pages (with valid hl parameter)
func buildGoogleActionPlan(geo RegionGeo, platform string, keywords []string, count int, googleBaseOverride string) []googleAction {
	if len(keywords) == 0 {
		keywords = geo.Keywords
	}
	if count <= 0 {
		count = 4
	}

	// Session-level virtual neighborhood coordinates (±0.025 deg ≈ 2.5km around city center)
	sessionLat := jitterCoord(geo.BaseLat, 0.025)
	sessionLon := jitterCoord(geo.BaseLon, 0.025)

	gBase := "https://www.google.com"
	newsBase := "https://news.google.com"
	if googleBaseOverride != "" {
		gBase = strings.TrimRight(googleBaseOverride, "/")
		newsBase = gBase
	}

	langParams := fmt.Sprintf("hl=%s&gl=%s", url.QueryEscape(geo.HL), url.QueryEscape(geo.GL))
	plan := make([]googleAction, 0, count)

	for i := 0; i < count; i++ {
		kw := keywords[rand.Intn(len(keywords))]
		encKW := url.QueryEscape(kw)
		// Action-level micro GPS drift (±0.0002 deg)
		lat := jitterCoord(sessionLat, 0.0002)
		lon := jitterCoord(sessionLon, 0.0002)
		dice := rand.Intn(100)

		switch platform {
		case "android":
			switch {
			case dice < 30:
				plan = append(plan, googleAction{Domain: "search", URL: fmt.Sprintf("%s/search?q=%s&%s", gBase, encKW, langParams)})
			case dice < 60:
				plan = append(plan, googleAction{Domain: "news", URL: fmt.Sprintf("%s/home?%s", newsBase, langParams)})
			case dice < 88:
				plan = append(plan, googleAction{Domain: "maps", URL: fmt.Sprintf("%s/maps/search/%s/@%.5f,%.5f,17z?%s", gBase, encKW, lat, lon, langParams)})
			default:
				if googleBaseOverride != "" {
					plan = append(plan, googleAction{Domain: "nettest", URL: gBase + "/generate_204"})
				} else {
					plan = append(plan, googleAction{Domain: "nettest", URL: "https://connectivitycheck.gstatic.com/generate_204"})
				}
			}
		case "ios", "macos":
			switch {
			case dice < 30:
				plan = append(plan, googleAction{Domain: "search", URL: fmt.Sprintf("%s/search?q=%s&%s", gBase, encKW, langParams)})
			case dice < 62:
				plan = append(plan, googleAction{Domain: "news", URL: fmt.Sprintf("%s/home?%s", newsBase, langParams)})
			case dice < 90:
				plan = append(plan, googleAction{Domain: "maps", URL: fmt.Sprintf("%s/maps/search/%s/@%.5f,%.5f,17z?%s", gBase, encKW, lat, lon, langParams)})
			default:
				if googleBaseOverride != "" {
					plan = append(plan, googleAction{Domain: "nettest", URL: gBase + "/hotspot-detect.html"})
				} else {
					plan = append(plan, googleAction{Domain: "nettest", URL: "https://captive.apple.com/hotspot-detect.html"})
				}
			}
		default: // windows / desktop
			switch {
			case dice < 30:
				plan = append(plan, googleAction{Domain: "search", URL: fmt.Sprintf("%s/search?q=%s&%s", gBase, encKW, langParams)})
			case dice < 60:
				plan = append(plan, googleAction{Domain: "news", URL: fmt.Sprintf("%s/home?%s", newsBase, langParams)})
			case dice < 85:
				plan = append(plan, googleAction{Domain: "maps", URL: fmt.Sprintf("%s/maps/search/%s/@%.5f,%.5f,17z?%s", gBase, encKW, lat, lon, langParams)})
			default:
				ecoURLs := []string{
					fmt.Sprintf("%s/?hl=%s", gBase, url.QueryEscape(geo.HL)),
					"https://about.google/",
					"https://safety.google/",
					fmt.Sprintf("https://support.google.com/?hl=%s", url.QueryEscape(geo.HL)),
				}
				if googleBaseOverride != "" {
					plan = append(plan, googleAction{Domain: "eco", URL: fmt.Sprintf("%s/eco?hl=%s", gBase, url.QueryEscape(geo.HL))})
				} else {
					plan = append(plan, googleAction{Domain: "eco", URL: ecoURLs[rand.Intn(len(ecoURLs))]})
				}
			}
		}
	}
	return plan
}
