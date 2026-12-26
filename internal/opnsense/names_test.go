package opnsense

import (
	"errors"
	"strings"
	"testing"

	"sigs.k8s.io/external-dns/endpoint"
)

func TestNames_Join(t *testing.T) {
	if got := joinName("App", "Example.com."); got != "app.example.com" {
		t.Errorf("join = %q", got)
	}
	if got := joinName("", "example.com"); got != "example.com" {
		t.Errorf("join empty host = %q", got)
	}
	if got := joinName("..", "example.com"); got != "example.com" {
		t.Errorf("join dots-only host = %q", got)
	}
	if got := joinName("host", ""); got != "host" {
		t.Errorf("join empty domain = %q", got)
	}
}

func TestNames_Split(t *testing.T) {
	domains := []string{"example.com", "internal.example.com"}
	cases := []struct {
		name       string
		wantHost   string
		wantDomain string
		wantErr    error
	}{
		{"app.example.com", "app", "example.com", nil},
		{"a.b.internal.example.com", "a.b", "internal.example.com", nil},
		{"App.Example.COM.", "app", "example.com", nil},
		{"badexample.com", "", "", ErrNameOutsideDomains},
		{"example.com", "", "", ErrApexName},
		{"*.example.com", "", "", ErrWildcard},
		{"other.org", "", "", ErrNameOutsideDomains},
		{"internal.example.com", "", "", ErrApexName},
		{"", "", "", ErrNameOutsideDomains},
		{"*.EXAMPLE.COM.", "", "", ErrWildcard},
		{"_acme-challenge.app.example.com", "_acme-challenge.app", "example.com", nil},
		// Registry names: the affix is external-dns's setting, so any of them
		// has to split, whatever characters it holds.
		{"k8s.main.a-app.example.com", "k8s.main.a-app", "example.com", nil},
		{"app-a-txt.internal.example.com", "app-a-txt", "internal.example.com", nil},
		{"k8s:a-app.example.com", "k8s:a-app", "example.com", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host, domain, err := splitName(tc.name, domains)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil || host != tc.wantHost || domain != tc.wantDomain {
				t.Errorf("split = (%q, %q, %v)", host, domain, err)
			}
		})
	}
}

// longHost builds a host part of n bytes whose labels are all within the label
// limit, for names near the limit on the whole name.
func longHost(n int) string {
	return strings.Repeat(strings.Repeat("a", 49)+".", n/50) + strings.Repeat("b", n%50)
}

func TestNames_Check(t *testing.T) {
	const domain = "example.com"
	fullHost := maxNameBytes - len("."+domain)
	cases := []struct {
		name string
		host string
		ok   bool
	}{
		{"one label", "app", true},
		{"several labels", "k8s.main.a-app", true},
		{"registry affix with other characters", "k8s:a-app", true},
		{"longest label", strings.Repeat("a", maxLabelBytes), true},
		{"longest name", longHost(fullHost), true},
		{"label one over", strings.Repeat("a", maxLabelBytes+1), false},
		{"inner label one over", "a." + strings.Repeat("a", maxLabelBytes+1) + ".b", false},
		{"name one over", longHost(fullHost + 1), false},
		{"empty last label", "router.", false},
		{"empty first label", ".router", false},
		{"empty inner label", "a..b", false},
		{"only empty labels", ".", false},
		{"trailing space", "router ", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkName(tc.host+"."+domain, tc.host, domain)
			if tc.ok && err != nil {
				t.Errorf("err = %v, want none", err)
			}
			if !tc.ok && !errors.Is(err, ErrNameInvalid) {
				t.Errorf("err = %v, want %v", err, ErrNameInvalid)
			}
		})
	}
}

func TestNames_PlainLabels(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"app", true},
		{"a", true},
		{"a.b.c", true},
		{"192-0-2-1", true},
		{"-app-", true},
		{"_acme-challenge.app", true},
		{"xn--fiq228c", true},
		{"k8s.main.a-app", true},
		{"", false},
		{".", false},
		{"router.", false},
		{".router", false},
		{"a..b", false},
		{"a b", false},
		{"router ", false},
		{"a/b", false},
		{"a:b", false},
		{`a"b`, false},
		{"a\nb", false},
		{"café", false},
		{"a\xffb", false},
		{"*", false},
		{"App", false},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			if got := hasPlainLabels(tc.host); got != tc.want {
				t.Errorf("hasPlainLabels(%q) = %v, want %v", tc.host, got, tc.want)
			}
		})
	}
}

func TestNames_InDomains(t *testing.T) {
	domains := []string{"example.com"}
	if !inDomains("x.example.com", domains) || inDomains("badexample.com", domains) || !inDomains("example.com", domains) {
		t.Error("inDomains label-boundary rule broken")
	}
	// inDomains trusts Config.Validate to have already normalised the
	// configured domains; a lingering trailing dot is not tolerated here.
	if inDomains("app.example.com", []string{"example.com."}) {
		t.Error("inDomains should not match against an un-normalised configured domain")
	}
}

func TestTTL_Clamp(t *testing.T) {
	for in, want := range map[endpoint.TTL]int64{-1: 0, 0: 0, 300: 300, 1 << 40: maxTTL} {
		if got := clampTTL(in); got != want {
			t.Errorf("clampTTL(%d) = %d, want %d", in, got, want)
		}
	}
	if ttlField(0) != "" || ttlField(300) != "300" {
		t.Error("ttlField")
	}
}
