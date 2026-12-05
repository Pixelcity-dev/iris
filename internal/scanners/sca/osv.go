package sca

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Pixelcity-dev/Iris/internal/core"
)

// DefaultOSVURL is the public OSV.dev API. Override with the IRIS_OSV_URL
// environment variable to use a mirror or an air-gapped proxy.
const DefaultOSVURL = "https://api.osv.dev"

const (
	osvBatchSize   = 1000
	osvConcurrency = 8
)

// osvClient looks dependencies up in an OSV-compatible API. Only package
// names, ecosystems and versions are sent; no source code or file paths.
type osvClient struct {
	base string
	http *http.Client
}

func newOSVClient(base string) *osvClient {
	if base == "" {
		base = DefaultOSVURL
	}
	return &osvClient{base: strings.TrimRight(base, "/"), http: &http.Client{Timeout: 30 * time.Second}}
}

type osvVuln struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
}

func (c *osvClient) do(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "iris-sca")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("osv: %s %s: %s", method, path, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
}

// queryIDs returns, for each dependency, the IDs of the advisories that
// affect it (index-aligned with deps).
func (c *osvClient) queryIDs(ctx context.Context, deps []Dependency) ([][]string, error) {
	ids := make([][]string, len(deps))
	for start := 0; start < len(deps); start += osvBatchSize {
		end := min(start+osvBatchSize, len(deps))
		type pkg struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		}
		type query struct {
			Package pkg    `json:"package"`
			Version string `json:"version"`
		}
		queries := make([]query, 0, end-start)
		for _, d := range deps[start:end] {
			queries = append(queries, query{pkg{d.Name, d.Ecosystem}, d.Version})
		}
		var resp struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
			} `json:"results"`
		}
		if err := c.do(ctx, http.MethodPost, "/v1/querybatch", map[string]any{"queries": queries}, &resp); err != nil {
			return nil, err
		}
		if len(resp.Results) != len(queries) {
			return nil, fmt.Errorf("osv: got %d results for %d queries", len(resp.Results), len(queries))
		}
		for i, r := range resp.Results {
			for _, v := range r.Vulns {
				ids[start+i] = append(ids[start+i], v.ID)
			}
		}
	}
	return ids, nil
}

// fetchVulns downloads the full records for the given advisory IDs.
func (c *osvClient) fetchVulns(ctx context.Context, ids []string) (map[string]*osvVuln, error) {
	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		firstErr error
		out      = make(map[string]*osvVuln, len(ids))
		sem      = make(chan struct{}, osvConcurrency)
	)
	for _, id := range ids {
		wg.Add(1)
		sem <- struct{}{}
		go func(id string) {
			defer wg.Done()
			defer func() { <-sem }()
			var v osvVuln
			err := c.do(ctx, http.MethodGet, "/v1/vulns/"+id, nil, &v)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			out[id] = &v
		}(id)
	}
	wg.Wait()
	return out, firstErr
}

// VulnFindings checks deps against OSV and returns one finding per
// (dependency, advisory) pair.
func VulnFindings(ctx context.Context, baseURL string, deps []Dependency) ([]core.Finding, error) {
	if len(deps) == 0 {
		return nil, nil
	}
	c := newOSVClient(baseURL)
	idsPerDep, err := c.queryIDs(ctx, deps)
	if err != nil {
		return nil, err
	}
	uniq := map[string]bool{}
	var all []string
	for _, ids := range idsPerDep {
		for _, id := range ids {
			if !uniq[id] {
				uniq[id] = true
				all = append(all, id)
			}
		}
	}
	vulns, err := c.fetchVulns(ctx, all)
	if err != nil {
		return nil, err
	}

	var findings []core.Finding
	for i, d := range deps {
		for _, id := range idsPerDep[i] {
			if v := vulns[id]; v != nil {
				findings = append(findings, vulnFinding(d, v))
			}
		}
	}
	return findings, nil
}

func vulnFinding(d Dependency, v *osvVuln) core.Finding {
	title := v.Summary
	if title == "" {
		title = "Known vulnerability"
	}
	fixes := fixedVersions(d, v)
	fix := "No patched version is listed; check the advisory for mitigations."
	if len(fixes) > 0 {
		fix = fmt.Sprintf("Upgrade %s to %s or later.", d.Name, strings.Join(fixes, " / "))
	}

	refs := []string{"https://osv.dev/" + v.ID}
	for _, r := range v.References {
		if len(refs) >= 6 {
			break
		}
		refs = append(refs, r.URL)
	}
	tags := append([]string{"dependency", "vulnerability", d.Ecosystem}, v.Aliases...)

	sev := vulnSeverity(v)
	meta := map[string]interface{}{
		"advisory":  v.ID,
		"aliases":   v.Aliases,
		"package":   d.Name,
		"version":   d.Version,
		"ecosystem": d.Ecosystem,
	}
	if len(fixes) > 0 {
		meta["fixed_versions"] = fixes
	}
	return core.Finding{
		RuleID:      "sca-vulnerable-dependency",
		Severity:    sev,
		Category:    "dependency",
		Title:       fmt.Sprintf("%s in %s %s", v.ID, d.Name, d.Version),
		Description: fmt.Sprintf("%s: %s", d.Name+"@"+d.Version, title),
		File:        d.File,
		Line:        d.Line,
		Code:        d.Name + " " + d.Version,
		Fix:         fix,
		References:  refs,
		Tags:        tags,
		Metadata:    meta,
		Confidence:  0.95,
	}
}

func fixedVersions(d Dependency, v *osvVuln) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range v.Affected {
		if !strings.EqualFold(a.Package.Name, d.Name) || a.Package.Ecosystem != d.Ecosystem {
			continue
		}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" && !seen[e.Fixed] {
					seen[e.Fixed] = true
					out = append(out, e.Fixed)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// vulnSeverity prefers the advisory's own rating, then a computed CVSS v3
// score, and falls back to MEDIUM so an unrated advisory is never hidden.
func vulnSeverity(v *osvVuln) core.Severity {
	switch strings.ToUpper(v.DatabaseSpecific.Severity) {
	case "CRITICAL":
		return core.SeverityCritical
	case "HIGH":
		return core.SeverityHigh
	case "MODERATE", "MEDIUM":
		return core.SeverityMedium
	case "LOW":
		return core.SeverityLow
	}
	for _, s := range v.Severity {
		if strings.HasPrefix(s.Score, "CVSS:3") {
			if score, ok := cvss3Score(s.Score); ok {
				switch {
				case score >= 9.0:
					return core.SeverityCritical
				case score >= 7.0:
					return core.SeverityHigh
				case score >= 4.0:
					return core.SeverityMedium
				case score > 0:
					return core.SeverityLow
				}
				return core.SeverityInfo
			}
		}
	}
	return core.SeverityMedium
}

// cvss3Score computes the CVSS v3.x base score from a vector string.
func cvss3Score(vector string) (float64, bool) {
	m := map[string]string{}
	for _, part := range strings.Split(vector, "/")[1:] {
		if k, val, ok := strings.Cut(part, ":"); ok {
			m[k] = val
		}
	}
	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	ui := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, i, a := cia[m["C"]], cia[m["I"]], cia[m["A"]]
	scopeChanged := m["S"] == "C"
	var pr float64
	switch m["PR"] {
	case "N":
		pr = 0.85
	case "L":
		pr = 0.62
		if scopeChanged {
			pr = 0.68
		}
	case "H":
		pr = 0.27
		if scopeChanged {
			pr = 0.5
		}
	}
	if av == 0 || ac == 0 || ui == 0 || pr == 0 || m["S"] == "" {
		return 0, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0, true
	}
	expl := 8.22 * av * ac * pr * ui
	score := impact + expl
	if scopeChanged {
		score = 1.08 * (impact + expl)
	}
	return roundUp1(math.Min(score, 10)), true
}

func roundUp1(x float64) float64 {
	return math.Ceil(x*10-1e-9) / 10
}
