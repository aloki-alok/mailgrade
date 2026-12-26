package checks

import (
	"fmt"
	"strings"

	"github.com/aloki-alok/mailgrade/internal/records"
)

// checkDMARC finds the _dmarc policy and grades its enforcement: reject and
// quarantine pass, none is monitor-only (warn), and a reduced pct or missing
// reporting address is noted.
func (s *Scanner) checkDMARC() Result {
	r := Result{Name: "DMARC"}
	recs, err := s.matchingTXT("_dmarc."+s.domain, func(t string) bool {
		return strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1")
	})
	if err != nil {
		return s.needsAnswer("DMARC", err)
	}
	if len(recs) == 0 {
		r.Status = Fail
		r.penalty = 20
		r.Summary = "no DMARC record"
		r.Fixes = []string{
			"Start monitoring, then tighten to quarantine and reject once reports look clean.",
			fmt.Sprintf(`publish: _dmarc.%s TXT "v=DMARC1; p=none; rua=mailto:dmarc@%s"`, s.domain, s.domain),
		}
		return r
	}

	d, _ := records.ParseDMARC(recs[0])
	r.Summary = "p=" + orNone(d.Policy)

	switch {
	case (d.Policy == "reject" || d.Policy == "quarantine") && d.Pct == "0":
		r.Status = Warn
		r.penalty = 10
		r.Findings = append(r.Findings, "pct=0 applies the policy to no mail, so it does not protect against spoofing")
		r.Fixes = append(r.Fixes, "Raise pct, or remove it so the policy covers all mail.")
	case d.Policy == "reject", d.Policy == "quarantine":
		r.Status = Pass
	case d.Policy == "none":
		r.Status = Warn
		r.penalty = 10
		r.Findings = append(r.Findings, "p=none only monitors; it does not protect against spoofing")
		r.Fixes = append(r.Fixes, "Once your reports look clean, move to p=quarantine and then p=reject.")
	default:
		r.Status = Warn
		r.penalty = 10
		r.Findings = append(r.Findings, "missing or unrecognized p= policy")
		r.Fixes = append(r.Fixes, "Set p=quarantine or p=reject.")
	}

	if d.RUA == "" {
		r.Status = worst(r.Status, Warn)
		r.penalty += 3
		r.Findings = append(r.Findings, "no rua= aggregate reporting address, so you get no visibility")
		r.Fixes = append(r.Fixes, "Add rua=mailto:<address> to receive aggregate reports.")
	}
	if pct := d.Pct; pct != "" && pct != "0" && pct != "100" {
		r.Findings = append(r.Findings, "pct="+pct+": the policy applies to only some mail")
	}
	return r
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}
