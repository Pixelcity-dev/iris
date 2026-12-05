package sca

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Pixelcity-dev/Iris/internal/core"
)

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParsers(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		file, body string
		want       []string
	}{
		{"go.mod", "module x\n\nrequire (\n\tgithub.com/a/b v1.2.3\n\tgithub.com/c/d v0.1.0 // indirect\n)\nrequire e.com/f v2.0.0\n",
			[]string{"Go:github.com/a/b@1.2.3", "Go:github.com/c/d@0.1.0", "Go:e.com/f@2.0.0"}},
		{"requirements.txt", "# c\nDjango==3.0.1\nrequests[security]==2.0.0 ; python_version>'3'\nflask>=1.0\n-r other.txt\n",
			[]string{"PyPI:django@3.0.1", "PyPI:requests@2.0.0"}},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"version":"1.0.0"},"node_modules/lodash":{"version":"4.17.15"},"node_modules/a/node_modules/@s/b":{"version":"1.0.0"}}}`,
			[]string{"npm:@s/b@1.0.0", "npm:lodash@4.17.15"}},
		{"Cargo.lock", "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"regex\"\nversion = \"1.5.0\"\n",
			[]string{"crates.io:serde@1.0.0", "crates.io:regex@1.5.0"}},
		{"Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (6.0.0)\n      rack (>= 2)\n    nokogiri (1.10.0-x86_64-linux)\n\nPLATFORMS\n  ruby\n",
			[]string{"RubyGems:rails@6.0.0", "RubyGems:nokogiri@1.10.0"}},
		{"composer.lock", `{"packages":[{"name":"a/b","version":"v1.2.3"},{"name":"c/d","version":"dev-main"}]}`,
			[]string{"Packagist:a/b@1.2.3"}},
		{"pom.xml", `<project><dependencies><dependency><groupId>org.x</groupId><artifactId>y</artifactId><version>1.0</version></dependency><dependency><groupId>o</groupId><artifactId>p</artifactId><version>${v}</version></dependency></dependencies></project>`,
			[]string{"Maven:org.x:y@1.0"}},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			var got []string
			for _, d := range CollectDependencies(write(t, dir, c.file, c.body)) {
				got = append(got, d.Ecosystem+":"+d.Name+"@"+d.Version)
			}
			if len(got) != len(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Fatalf("got %v, want %v", got, c.want)
				}
			}
		})
	}
}

func TestCVSS3(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": 5.5,
	}
	for v, want := range cases {
		got, ok := cvss3Score(v)
		if !ok || got != want {
			t.Errorf("%s = %v, want %v", v, got, want)
		}
	}
}

func osvServer(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			var req struct {
				Queries []struct {
					Package struct{ Name string } `json:"package"`
				} `json:"queries"`
			}
			json.NewDecoder(r.Body).Decode(&req)
			type res struct {
				Vulns []map[string]string `json:"vulns"`
			}
			out := struct {
				Results []res `json:"results"`
			}{}
			for _, q := range req.Queries {
				if q.Package.Name == "lodash" {
					out.Results = append(out.Results, res{[]map[string]string{{"id": "GHSA-test"}}})
				} else {
					out.Results = append(out.Results, res{})
				}
			}
			json.NewEncoder(w).Encode(out)
		case r.URL.Path == "/v1/vulns/GHSA-test":
			w.Write([]byte(`{"id":"GHSA-test","aliases":["CVE-2020-1"],"summary":"Prototype pollution",
			"database_specific":{"severity":"HIGH"},
			"affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}],
			"references":[{"url":"https://example.com/adv"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestVulnCheck(t *testing.T) {
	srv := osvServer(t)
	defer srv.Close()
	t.Setenv("IRIS_OSV_URL", srv.URL)

	dir := t.TempDir()
	write(t, dir, "package-lock.json", `{"packages":{"node_modules/lodash":{"version":"4.17.15"},"node_modules/ok":{"version":"1.0.0"}}}`)

	s := NewSCAScanner()

	// Off by default: no network, no vulnerability findings.
	got, err := s.Scan(context.Background(), core.Target{Kind: core.TargetFS, URI: dir}, nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("default scan: %v %v", got, err)
	}

	got, err = s.Scan(context.Background(), core.Target{Kind: core.TargetFS, URI: dir,
		Options: map[string]interface{}{"vuln_check": true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("want 1 finding, got %d: %+v", len(got), got)
	}
	f := got[0]
	if f.Severity != core.SeverityHigh || f.Fix != "Upgrade lodash to 4.17.21 or later." || f.Metadata["advisory"] != "GHSA-test" {
		t.Errorf("unexpected finding: %+v", f)
	}
}

func TestVulnCheckErrorKeepsInventory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", 500) }))
	defer srv.Close()
	t.Setenv("IRIS_OSV_URL", srv.URL)

	dir := t.TempDir()
	write(t, dir, "go.mod", "module x\nrequire a.com/b v1.0.0\n")
	got, err := NewSCAScanner().Scan(context.Background(), core.Target{Kind: core.TargetFS, URI: dir,
		Options: map[string]interface{}{"vuln_check": true}}, nil)
	if err == nil || len(got) != 1 {
		t.Fatalf("want error plus inventory finding, got %v, %v", got, err)
	}
}
