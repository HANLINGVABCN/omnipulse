package config

import (
	_ "embed"
	"encoding/json"
	"strings"
	"sync"
)

//go:embed regions_catalog.json
var regionsCatalogRaw []byte

type RegionCatalog struct {
	Continents []CatalogContinent `json:"continents"`
	Entries    []RegionEntry      `json:"entries"`
}

type CatalogContinent struct {
	ID        string           `json:"id"`
	Name      string           `json:"name"`
	Countries []CatalogCountry `json:"countries"`
}

type CatalogCountry struct {
	ID     string         `json:"id"`
	Name   string         `json:"name"`
	States []CatalogState `json:"states"`
}

type CatalogState struct {
	ID     string        `json:"id"`
	Name   string        `json:"name"`
	Cities []CatalogCity `json:"cities"`
}

type CatalogCity struct {
	ID       string  `json:"id"`
	CityID   string  `json:"city_id"`
	Name     string  `json:"name"`
	Label    string  `json:"label"`
	Lat      float64 `json:"lat"`
	Lon      float64 `json:"lon"`
	Timezone string  `json:"timezone"`
}

type RegionEntry struct {
	ID          string   `json:"id"`
	CountryCode string   `json:"country_code"`
	CountryName string   `json:"country_name"`
	StateID     string   `json:"state_id"`
	StateName   string   `json:"state_name"`
	CityID      string   `json:"city_id"`
	CityName    string   `json:"city_name"`
	Label       string   `json:"label"`
	Lat         float64  `json:"lat"`
	Lon         float64  `json:"lon"`
	HL          string   `json:"hl"`
	GL          string   `json:"gl"`
	Timezone    string   `json:"timezone"`
	StaticURLs  []string `json:"static_urls"`
}

var (
	catalogOnce    sync.Once
	catalogCached  *RegionCatalog
	catalogByID    map[string]*RegionEntry
	catalogByCC    map[string]*RegionEntry
)

func loadCatalog() {
	catalogOnce.Do(func() {
		var cat RegionCatalog
		_ = json.Unmarshal(regionsCatalogRaw, &cat)
		catalogCached = &cat
		catalogByID = make(map[string]*RegionEntry, len(cat.Entries))
		catalogByCC = make(map[string]*RegionEntry)
		for i := range cat.Entries {
			e := &cat.Entries[i]
			catalogByID[strings.ToUpper(e.ID)] = e
			cc := strings.ToUpper(e.CountryCode)
			// Prefer Los_Angeles as default for bare "US"
			if _, exists := catalogByCC[cc]; !exists || e.ID == "US-CA-Los_Angeles" {
				catalogByCC[cc] = e
			}
		}
	})
}

func GetRegionCatalog() *RegionCatalog {
	loadCatalog()
	return catalogCached
}

func RawRegionCatalogJSON() []byte {
	return regionsCatalogRaw
}

// LookupRegionEntry resolves either a full state/city ID (e.g. "US-CA-Los_Angeles", "US-TX-Dallas", "JP-Tokyo")
// or a 2-letter country code (e.g. "US", "TW", "JP").
func LookupRegionEntry(idOrCode string) *RegionEntry {
	loadCatalog()
	key := strings.ToUpper(strings.TrimSpace(idOrCode))
	if key == "" {
		return nil
	}
	if e, ok := catalogByID[key]; ok {
		return e
	}
	if e, ok := catalogByCC[key]; ok {
		return e
	}
	if key == "GB" {
		if e, ok := catalogByCC["UK"]; ok {
			return e
		}
	} else if key == "UK" {
		if e, ok := catalogByCC["GB"]; ok {
			return e
		}
	}
	// Prefix match for state codes like "US-CA" -> first CA city
	for i := range catalogCached.Entries {
		e := &catalogCached.Entries[i]
		if strings.HasPrefix(strings.ToUpper(e.ID), key+"-") {
			return e
		}
	}
	return nil
}
