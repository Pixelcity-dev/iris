package sca

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// OSV ecosystem names for the package managers Iris understands.
const (
	ecoGo        = "Go"
	ecoNPM       = "npm"
	ecoPyPI      = "PyPI"
	ecoCrates    = "crates.io"
	ecoMaven     = "Maven"
	ecoRubyGems  = "RubyGems"
	ecoPackagist = "Packagist"
)

// Dependency is one pinned package found in a manifest or lockfile. Only
// dependencies with an exact version are returned: a vulnerability lookup for
// a range such as "^1.2.0" would be a guess.
type Dependency struct {
	Ecosystem string
	Name      string
	Version   string
	File      string
	Line      int
}

// depParsers maps a file name to the parser that extracts pinned versions.
// Lockfiles are preferred over manifests because they hold resolved versions.
var depParsers = map[string]func(path string, data []byte) []Dependency{
	"go.mod":            parseGoMod,
	"package-lock.json": parseNPMLock,
	"requirements.txt":  parseRequirements,
	"Cargo.lock":        parseCargoLock,
	"Gemfile.lock":      parseGemfileLock,
	"composer.lock":     parseComposerLock,
	"pom.xml":           parsePOM,
}

// CollectDependencies returns the pinned dependencies declared at path, or nil
// when the file is not a supported manifest or cannot be read.
func CollectDependencies(path string) []Dependency {
	parse, ok := depParsers[filepath.Base(path)]
	if !ok {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return parse(path, data)
}

func parseGoMod(path string, data []byte) []Dependency {
	var deps []Dependency
	inBlock := false
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		switch {
		case line == "":
			continue
		case inBlock && line == ")":
			inBlock = false
			continue
		case line == "require (":
			inBlock = true
			continue
		case strings.HasPrefix(line, "require "):
			line = strings.TrimSpace(strings.TrimPrefix(line, "require"))
		case !inBlock:
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasPrefix(f[1], "v") {
			continue
		}
		deps = append(deps, Dependency{ecoGo, f[0], strings.TrimPrefix(f[1], "v"), path, i + 1})
	}
	return deps
}

func parseNPMLock(path string, data []byte) []Dependency {
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if json.Unmarshal(data, &lock) != nil {
		return nil
	}
	seen := map[string]bool{}
	var deps []Dependency
	add := func(name, version string) {
		key := name + "@" + version
		if name == "" || version == "" || seen[key] {
			return
		}
		seen[key] = true
		deps = append(deps, Dependency{ecoNPM, name, version, path, 0})
	}
	// lockfileVersion 2/3 keys are "node_modules/a/node_modules/@s/b".
	for key, p := range lock.Packages {
		if p.Link {
			continue
		}
		if idx := strings.LastIndex(key, "node_modules/"); idx >= 0 {
			add(key[idx+len("node_modules/"):], p.Version)
		}
	}
	// lockfileVersion 1 only has the nested "dependencies" map.
	if len(lock.Packages) == 0 {
		for name, d := range lock.Dependencies {
			add(name, d.Version)
		}
	}
	sortDeps(deps)
	return deps
}

var reqLine = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.+!_-]+)`)

func parseRequirements(path string, data []byte) []Dependency {
	var deps []Dependency
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if m := reqLine.FindStringSubmatch(line); m != nil {
			deps = append(deps, Dependency{ecoPyPI, strings.ToLower(m[1]), m[2], path, i + 1})
		}
	}
	return deps
}

func parseCargoLock(path string, data []byte) []Dependency {
	var deps []Dependency
	var name, version string
	flush := func(line int) {
		if name != "" && version != "" {
			deps = append(deps, Dependency{ecoCrates, name, version, path, line})
		}
		name, version = "", ""
	}
	start := 0
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "[[package]]":
			flush(start)
			start = i + 1
		case strings.HasPrefix(line, "name = "):
			name = strings.Trim(strings.TrimPrefix(line, "name = "), `"`)
		case strings.HasPrefix(line, "version = "):
			version = strings.Trim(strings.TrimPrefix(line, "version = "), `"`)
		}
	}
	flush(start)
	return deps
}

var gemSpec = regexp.MustCompile(`^    ([A-Za-z0-9_.-]+) \(([0-9][^)\s-]*)(?:-[a-z0-9_-]+)?\)$`)

func parseGemfileLock(path string, data []byte) []Dependency {
	var deps []Dependency
	inSpecs := false
	for i, raw := range strings.Split(string(data), "\n") {
		raw = strings.TrimRight(raw, "\r")
		if strings.TrimSpace(raw) == "specs:" {
			inSpecs = true
			continue
		}
		if raw != "" && !strings.HasPrefix(raw, " ") {
			inSpecs = false
		}
		if !inSpecs {
			continue
		}
		// Gem entries sit at four spaces; their own dependencies at six.
		if m := gemSpec.FindStringSubmatch(raw); m != nil {
			deps = append(deps, Dependency{ecoRubyGems, m[1], m[2], path, i + 1})
		}
	}
	return deps
}

func parseComposerLock(path string, data []byte) []Dependency {
	var lock struct {
		Packages    []struct{ Name, Version string } `json:"packages"`
		PackagesDev []struct{ Name, Version string } `json:"packages-dev"`
	}
	if json.Unmarshal(data, &lock) != nil {
		return nil
	}
	var deps []Dependency
	for _, p := range append(lock.Packages, lock.PackagesDev...) {
		if v := strings.TrimPrefix(p.Version, "v"); p.Name != "" && v != "" && v[0] >= '0' && v[0] <= '9' {
			deps = append(deps, Dependency{ecoPackagist, p.Name, v, path, 0})
		}
	}
	sortDeps(deps)
	return deps
}

func parsePOM(path string, data []byte) []Dependency {
	var pom struct {
		Dependencies []struct {
			GroupID    string `xml:"groupId"`
			ArtifactID string `xml:"artifactId"`
			Version    string `xml:"version"`
		} `xml:"dependencies>dependency"`
	}
	if xml.Unmarshal(data, &pom) != nil {
		return nil
	}
	var deps []Dependency
	for _, d := range pom.Dependencies {
		v := strings.TrimSpace(d.Version)
		// Property placeholders and version ranges are not resolvable here.
		if v == "" || strings.ContainsAny(v, "${[(,") {
			continue
		}
		deps = append(deps, Dependency{ecoMaven, strings.TrimSpace(d.GroupID) + ":" + strings.TrimSpace(d.ArtifactID), v, path, 0})
	}
	return deps
}

func sortDeps(deps []Dependency) {
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].Name != deps[j].Name {
			return deps[i].Name < deps[j].Name
		}
		return deps[i].Version < deps[j].Version
	})
}
