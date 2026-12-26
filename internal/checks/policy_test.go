package checks

import (
	"net"
	"strings"
	"testing"

	"github.com/aloki-alok/mailgrade/internal/dns"
)

type zone map[string][]string

func (z zone) TXT(name string) ([]string, error) {
	if recs, ok := z[name]; ok {
		return recs, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}
func (z zone) MX(string) ([]dns.MXHost, error) { return nil, nil }
func (z zone) IPs(string) ([]net.IP, error)    { return nil, nil }
func (z zone) PTR(net.IP) ([]string, error)    { return nil, nil }
func (z zone) TLSA(string) ([]string, error)   { return nil, nil }

func scanner(z zone) *Scanner { return &Scanner{domain: "example.com", res: z} }

func TestSPFPolicyComesFromWhereverTheRecordRedirects(t *testing.T) {
	const redirect = "v=spf1 redirect=_spf.example.net"
	cases := []struct {
		name    string
		zone    zone
		status  Status
		penalty int
		summary string
	}{
		{"soft fail behind a redirect", zone{"example.com": {redirect}, "_spf.example.net": {"v=spf1 ip4:192.0.2.1 ~all"}}, Pass, 0, "~all"},
		{"two redirects deep", zone{"example.com": {redirect}, "_spf.example.net": {"v=spf1 redirect=b.example.net"}, "b.example.net": {"v=spf1 -all"}}, Pass, 0, "-all"},
		{"pass-all behind a redirect", zone{"example.com": {redirect}, "_spf.example.net": {"v=spf1 +all"}}, Fail, 20, "+all"},
		{"no all anywhere", zone{"example.com": {redirect}, "_spf.example.net": {"v=spf1 mx"}}, Warn, 8, "no all"},
		{"own all wins over the redirect", zone{"example.com": {"v=spf1 -all redirect=_spf.example.net"}, "_spf.example.net": {"v=spf1 +all"}}, Pass, 0, "-all"},
		{"redirect to a name with no SPF", zone{"example.com": {redirect}}, Fail, 20, "no SPF record"},
		{"redirect loop", zone{"example.com": {"v=spf1 redirect=example.com"}}, Fail, 20, "loop"},
		{"two records", zone{"example.com": {"v=spf1 -all", "v=spf1 mx -all"}}, Fail, 20, "2 SPF records"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := scanner(c.zone).checkSPF()
			if r.Status != c.status || r.penalty != c.penalty || !strings.Contains(r.Summary, c.summary) {
				t.Fatalf("got %s -%d %q, want %s -%d containing %q", r.Status, r.penalty, r.Summary, c.status, c.penalty, c.summary)
			}
		})
	}
}

func TestDMARCThatAppliesToNoMailIsNotEnforcement(t *testing.T) {
	r := scanner(zone{"_dmarc.example.com": {"v=DMARC1; p=quarantine; pct=0; rua=mailto:a@example.com"}}).checkDMARC()
	if r.Status != Warn || r.penalty != 10 {
		t.Fatalf("got %s -%d, want warn -10", r.Status, r.penalty)
	}
}
