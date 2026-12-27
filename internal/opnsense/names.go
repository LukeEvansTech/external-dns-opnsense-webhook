package opnsense

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"sigs.k8s.io/external-dns/endpoint"
)

// normaliseName lower-cases a DNS name and trims a trailing dot.
func normaliseName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

// joinName builds the FQDN the provider compares on. Lookups always compare
// joined names so hand-made rows split differently are still found.
func joinName(hostname, domain string) string {
	h, d := normaliseName(hostname), normaliseName(domain)
	if strings.Trim(h, ".") == "" {
		h = ""
	}
	if h == "" {
		return d
	}
	if d == "" {
		return h
	}
	return h + "." + d
}

// matchesDomain reports whether name equals domain or is a name under it,
// matching at a label boundary: "badexample.com" does not match
// "example.com". domain is compared as given; callers pass already
// normalised configured domains.
func matchesDomain(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}

// inDomains reports whether name is a configured domain or a name under one,
// matching at a label boundary: "badexample.com" is not under "example.com".
func inDomains(name string, domains []string) bool {
	name = normaliseName(name)
	for _, d := range domains {
		if matchesDomain(name, d) {
			return true
		}
	}
	return false
}

// splitName picks the longest configured domain that is a suffix of name at
// a label boundary and returns (hostname, domain). Apex names have no
// hostname and are rejected; wildcards are rejected on write in v1; names
// outside every configured domain are rejected rather than guessed.
func splitName(name string, domains []string) (string, string, error) {
	name = normaliseName(name)
	best := ""
	for _, d := range domains {
		if matchesDomain(name, d) && len(d) > len(best) {
			best = d
		}
	}
	if best == "" {
		return "", "", fmt.Errorf("%w: %q", ErrNameOutsideDomains, name)
	}
	if name == best {
		return "", "", fmt.Errorf("%w: %q", ErrApexName, name)
	}
	host := strings.TrimSuffix(name, "."+best)
	if strings.Contains(host, "*") {
		return "", "", fmt.Errorf("%w: %q", ErrWildcard, name)
	}
	return host, best, nil
}

// checkName reports why a normalised name, split into host and domain, cannot be
// written: a label is empty or too long, the name is too long, or host and
// domain do not join back to it, so its row would be read as another name.
//
// It holds for every name that is written, the registry's included, so it says
// nothing about characters (see hasPlainLabels). A delete writes no name and
// is not checked: it has to reach whatever row the table holds.
func checkName(name, host, domain string) error {
	if len(name) > maxNameBytes {
		return fmt.Errorf("%w: %q is %d bytes, over the limit of %d", ErrNameInvalid, name, len(name), maxNameBytes)
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" {
			return fmt.Errorf("%w: %q has an empty label", ErrNameInvalid, name)
		}
		if len(label) > maxLabelBytes {
			return fmt.Errorf("%w: %q has a label of %d bytes, over the limit of %d", ErrNameInvalid, name, len(label), maxLabelBytes)
		}
	}
	if joined := joinName(host, domain); joined != name {
		return fmt.Errorf("%w: %q would read back as %q", ErrNameInvalid, name, joined)
	}
	return nil
}

// hasPlainAddressLabels checks the original spelling for ASCII and the
// normalised host for the allowed label characters.
func hasPlainAddressLabels(raw, host string) bool {
	return !strings.ContainsFunc(strings.TrimSpace(raw), func(r rune) bool { return r > unicode.MaxASCII }) &&
		hasPlainLabels(host)
}

// hasPlainLabels reports whether every label of a normalised host part is
// non-empty and holds only ASCII letters, digits, "-" and "_". Underscores are
// for service labels such as _acme-challenge; a wildcard is not a plain label.
//
// Check every source name and every address write. TXT writes may carry
// a registry affix with other characters configured in external-dns.
func hasPlainLabels(host string) bool {
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || strings.ContainsFunc(label, notPlainRune) {
			return false
		}
	}
	return true
}

func notPlainRune(r rune) bool {
	return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_'
}

// isWildcard reports whether a name carries a wildcard label.
func isWildcard(name string) bool { return strings.Contains(name, "*") }

// clampTTL maps an external-dns TTL onto the model's range: unset or
// negative means 0 (unset), anything above the IntegerField ceiling is
// clamped.
func clampTTL(ttl endpoint.TTL) int64 {
	switch {
	case ttl <= 0:
		return 0
	case int64(ttl) > maxTTL:
		return maxTTL
	default:
		return int64(ttl)
	}
}

// ttlField renders a TTL for the write body; the model treats "" as unset.
func ttlField(ttl int64) string {
	if ttl <= 0 {
		return ""
	}
	return strconv.FormatInt(ttl, 10)
}
