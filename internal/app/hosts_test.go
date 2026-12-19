package app

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"

	"k8c.io/agent-sandbox/internal/pkghosts"
)

var declared = []pkghosts.Host{
	{Name: "git.example.com", Sources: []string{".git/config", "package.json"}},
	{Name: "github.com", Sources: []string{".git/config"}, Shared: true},
	{Name: "npm.corp.example", Sources: []string{".npmrc"}},
	{Name: "proxy.golang.org", Sources: []string{"go.mod"}},
}

func TestOfferDeclaredHostsYes(t *testing.T) {
	var out bytes.Buffer
	var asked string
	confirm := func(q string, def bool) (bool, error) {
		asked = q
		if !def {
			t.Error("the question defaults to no")
		}
		return true, nil
	}
	got, err := offerDeclaredHosts(declared, []string{"proxy.golang.org"}, true, confirm, &out)
	if err != nil || !slices.Equal(got, []string{"git.example.com", "npm.corp.example"}) {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, want := range []string{"git.example.com", ".git/config, package.json", "npm.corp.example", "github.com", "shared"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "proxy.golang.org") {
		t.Errorf("an allowed host was listed:\n%s", out.String())
	}
	if !strings.Contains(asked, "allowlist") {
		t.Errorf("question = %q", asked)
	}
}

func TestOfferDeclaredHostsNo(t *testing.T) {
	no := func(string, bool) (bool, error) { return false, nil }
	if got, err := offerDeclaredHosts(declared, nil, true, no, &bytes.Buffer{}); err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
}

// Without a terminal nothing is added and nothing is asked: the hosts are
// listed with what to do.
func TestOfferDeclaredHostsNonInteractive(t *testing.T) {
	var out bytes.Buffer
	ask := func(string, bool) (bool, error) { return false, errors.New("asked") }
	got, err := offerDeclaredHosts(declared, nil, false, ask, &out)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
	if !strings.Contains(out.String(), "npm.corp.example") || !strings.Contains(out.String(), "allow_domains") {
		t.Errorf("output:\n%s", out.String())
	}
}

// Only shared hosts, or nothing new: no question.
func TestOfferDeclaredHostsNothingToAsk(t *testing.T) {
	ask := func(string, bool) (bool, error) { return false, errors.New("asked") }
	for _, hs := range [][]pkghosts.Host{nil, declared[1:2], declared[3:]} {
		if got, err := offerDeclaredHosts(hs, []string{"*.golang.org"}, true, ask, &bytes.Buffer{}); err != nil || len(got) != 0 {
			t.Errorf("%v: got %v, %v", hs, got, err)
		}
	}
}

func TestScaffoldConfigAllowDomains(t *testing.T) {
	var got struct {
		AllowDomains []string `toml:"allow_domains"`
	}
	cfg := scaffoldConfig("", nil, []string{"git.example.com", "npm.corp.example"})
	if _, err := toml.Decode(cfg, &got); err != nil || !slices.Equal(got.AllowDomains, []string{"git.example.com", "npm.corp.example"}) {
		t.Errorf("allow_domains = %v, %v\n%s", got.AllowDomains, err, cfg)
	}
}
