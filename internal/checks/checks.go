// Package checks runs a domain's mail-posture checks and scores them. Each
// check resolves the records it needs, applies a pure parser from the records
// package, and returns a Result with a status, findings, and the fix to apply.
// A Scanner threads data discovered early (the MX hosts and their IPs) into the
// later checks that need it.
package checks

import (
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/aloki-alok/mailgrade/internal/dns"
)

// Status is the outcome of a single check.
type Status int

const (
	// Pass: configured well.
	Pass Status = iota
	// Warn: works but weak (for example DMARC p=none).
	Warn
	// Fail: missing or broken, and it affects deliverability.
	Fail
	// NA: legitimately not applicable (for example BIMI, or no MX on a
	// non-sending domain). Never penalized.
	NA
	// Skip: could not test from this machine (for example port 25 blocked).
	// Never penalized, since it reflects the runner, not the domain.
	Skip
)

func (s Status) String() string {
	switch s {
	case Pass:
		return "pass"
	case Warn:
		return "warn"
	case Fail:
		return "fail"
	case NA:
		return "na"
	default:
		return "skip"
	}
}

// Result is one check's outcome.
type Result struct {
	Name     string   `json:"name"`
	Status   Status   `json:"status"`
	Summary  string   `json:"summary"`
	Findings []string `json:"findings,omitempty"`
	Fixes    []string `json:"fixes,omitempty"`
	// penalty is the points this result subtracts from 100. Set by each check.
	penalty int
}

// Report is a full scan of one domain.
type Report struct {
	Domain  string   `json:"domain"`
	Results []Result `json:"results"`
	Score   int      `json:"score"`
	Grade   string   `json:"grade"`
}

// Options tunes a scan.
type Options struct {
	Resolver    string        // pinned nameserver, or "" for the system resolver
	Selector    string        // DKIM selector override
	Timeout     time.Duration // per-lookup timeout
	SkipNetwork bool          // skip checks that open TCP connections (MX reachability, STARTTLS)
	SendingIPs  []string      // extra IPs to reverse-check and run against blocklists
}

type resolver interface {
	MX(domain string) ([]dns.MXHost, error)
	TXT(name string) ([]string, error)
	IPs(host string) ([]net.IP, error)
	PTR(ip net.IP) ([]string, error)
	TLSA(name string) ([]string, error)
}

// Scanner holds a scan's shared state: the resolver and the MX data the MX
// check discovers for the reachability, PTR, STARTTLS, and DANE checks to reuse.
type Scanner struct {
	domain string
	res    resolver
	opts   Options

	mx     []dns.MXHost
	mxIPs  map[string][]net.IP
	nullMX bool
	spf    string // the domain's SPF record, cached by the SPF check for reuse

	unanswered error
}

// Run scans a domain and returns a scored report. Checks run in a fixed order;
// the MX check runs first because later checks reuse its discovered hosts.
func Run(domain string, opts Options) (Report, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	s := &Scanner{
		domain: domain,
		res:    dns.New(opts.Resolver, opts.Timeout),
		opts:   opts,
		mxIPs:  map[string][]net.IP{},
	}

	var results []Result
	for _, check := range []func() Result{
		s.checkMX,
		s.checkSPF,
		s.checkDKIM,
		s.checkDMARC,
		s.checkPTR,
		s.checkSTARTTLS,
		s.checkMTASTS,
		s.checkTLSRPT,
		s.checkDANE,
		s.checkBIMI,
		s.checkDNSBL,
	} {
		results = append(results, check())
		if s.unanswered != nil {
			return Report{}, s.unanswered
		}
	}

	score, grade := scoreOf(results)
	return Report{Domain: domain, Results: results, Score: score, Grade: grade}, nil
}

// scoreOf sums the per-result penalties, floors the score at 0, and grades it.
func scoreOf(results []Result) (int, string) {
	score := 100
	for _, r := range results {
		score -= r.penalty
	}
	if score < 0 {
		score = 0
	}
	return score, letter(score)
}

func letter(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

// smtpTimeout is the dial timeout for port-25 connections. It is longer than the
// per-lookup DNS timeout because mail servers commonly throttle SMTP connections
// from unfamiliar IPs, so a short timeout would skip reachable hosts.
func (s *Scanner) smtpTimeout() time.Duration {
	if s.opts.Timeout > 10*time.Second {
		return s.opts.Timeout
	}
	return 10 * time.Second
}

func (s *Scanner) matchingTXT(name string, pred func(string) bool) ([]string, error) {
	recs, err := s.res.TXT(name)
	if err != nil && !isNotFound(err) {
		return nil, err
	}
	var out []string
	for _, r := range recs {
		if pred(r) {
			out = append(out, r)
		}
	}
	return out, nil
}

// firstTXT returns the first TXT record at name matching pred, or "" and false.
func (s *Scanner) firstTXT(name string, pred func(string) bool) (string, bool) {
	recs, err := s.matchingTXT(name, pred)
	if err != nil || len(recs) == 0 {
		return "", false
	}
	return recs[0], true
}

func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

func noAnswer(name string) Result {
	return Result{Name: name, Status: Skip, Summary: "not tested: the DNS lookup got no answer"}
}

func (s *Scanner) needsAnswer(name string, err error) Result {
	s.unanswered = fmt.Errorf("no grade for %s: the %s lookup got no answer: %w", s.domain, name, err)
	return noAnswer(name)
}
