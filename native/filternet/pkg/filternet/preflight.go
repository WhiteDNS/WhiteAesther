package filternet

import (
	"context"
	"strings"
	"sync"
	"time"
)

type PreFlightResult struct {
	OK                   bool     `json:"ok"`
	QUICBlocked          bool     `json:"quic_blocked"`
	DNSSpoofed           bool     `json:"dns_spoofed"`
	HTTPSRRStripped      bool     `json:"https_rr_stripped"`
	SNIResetConfirmed    bool     `json:"sni_reset_confirmed"`
	AntiFragTrapDetected bool     `json:"anti_frag_trap_detected"`
	WorkingEvasions      []string `json:"working_evasions,omitempty"`
	BestEvasionMethod    string   `json:"best_evasion_method"`
	WorkingBareIPDoH     []string `json:"working_bare_ip_doh,omitempty"`
	CleanTCP53Servers    []string `json:"clean_tcp53_servers,omitempty"`
	RecommendedEchDNS    string   `json:"recommended_ech_dns,omitempty"`
	ElapsedMs            int64    `json:"elapsed_ms"`
}

func RunPreFlight(ctx context.Context, opts Options) (*PreFlightResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	pn, err := NewProbeNet(opts.InterfaceName, opts.SourceIP, opts.SocketProtector, opts.CustomDialContext)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	dnsMap := make(map[string]DNSResult, 5)
	dpiMap := make(map[string]TLSResult, 8)
	var (
		mu          sync.Mutex
		wg          sync.WaitGroup
		port443     PortCheckResult
		quicCF      QUICCheckResult
		doqAdGuard  QUICCheckResult
		doh1111H2   DoHCheckResult
		doh9999     DoHCheckResult
		doh8888     DoHCheckResult
		dohAdGuard  DoHCheckResult
	)

	dnsSpecs := []struct {
		key    string
		server string
		port   int
		proto  string
		domain string
		qtype  uint16
	}{
		{"udp53_1111_x", "1.1.1.1", 53, "udp", "x.com", 1},
		{"tcp53_1111_x", "1.1.1.1", 53, "tcp", "x.com", 1},
		{"tcp53_8888_x", "8.8.8.8", 53, "tcp", "x.com", 1},
		{"tcp53_9999_x", "9.9.9.9", 53, "tcp", "x.com", 1},
		{"udp53_8844_https_rr", "8.8.4.4", 53, "udp", "cloudflare.com", 65},
	}
	for _, s := range dnsSpecs {
		wg.Add(1)
		go func(sc struct {
			key    string
			server string
			port   int
			proto  string
			domain string
			qtype  uint16
		}) {
			defer wg.Done()
			r := QueryDNSRaw(pctx, pn, sc.server, sc.domain, sc.qtype, sc.port, sc.proto, 2200*time.Millisecond)
			mu.Lock()
			dnsMap[sc.key] = r
			mu.Unlock()
		}(s)
	}

	wg.Add(7)
	go func() {
		defer wg.Done()
		port443 = ProbeTCPPort(pctx, pn, "104.16.132.229", 443, 2000*time.Millisecond)
	}()
	go func() {
		defer wg.Done()
		quicCF = QUICUDPProbe(pctx, pn, "104.16.132.229", "cloudflare.com", "h3", 443, 2200*time.Millisecond)
	}()
	go func() {
		defer wg.Done()
		doqAdGuard = QUICUDPProbe(pctx, pn, "94.140.14.14", "dns.adguard-dns.com", "doq", 853, 2200*time.Millisecond)
	}()
	go func() {
		defer wg.Done()
		doh1111H2 = DoHProbeWire(pctx, pn, "1.1.1.1", "1.1.1.1", true, 2600*time.Millisecond)
	}()
	go func() {
		defer wg.Done()
		doh9999 = DoHProbeWire(pctx, pn, "9.9.9.9", "9.9.9.9", true, 2600*time.Millisecond)
	}()
	go func() {
		defer wg.Done()
		doh8888 = DoHProbeWire(pctx, pn, "8.8.8.8", "8.8.8.8", false, 2600*time.Millisecond)
	}()
	go func() {
		defer wg.Done()
		dohAdGuard = DoHProbeWire(pctx, pn, "94.140.14.14", "94.140.14.14", false, 2600*time.Millisecond)
	}()

	dpiSpecs := []struct {
		key  string
		ip   string
		sni  string
		mode string
	}{
		{"cloudflare_tls", "104.16.132.229", "cloudflare.com", "normal"},
		{"cf_clean_rec_split_2", "104.16.132.229", "cloudflare.com", "rec_split_2"},
		{"x_normal", "104.16.132.229", "x.com", "normal"},
		{"x_split_5b", "104.16.132.229", "x.com", "split_5b"},
		{"x_rec_hdr_split", "104.16.132.229", "x.com", "rec_hdr_split"},
		{"x_split_2b", "104.16.132.229", "x.com", "split_2b"},
		{"x_rec_split_2", "104.16.132.229", "x.com", "rec_split_2"},
		{"x_rec_split_5", "104.16.132.229", "x.com", "rec_split_5"},
	}
	for _, s := range dpiSpecs {
		wg.Add(1)
		go func(sc struct {
			key  string
			ip   string
			sni  string
			mode string
		}) {
			defer wg.Done()
			r := RawTLSProbe(pctx, pn, sc.ip, sc.sni, sc.mode, 443, 2500*time.Millisecond)
			mu.Lock()
			dpiMap[sc.key] = r
			mu.Unlock()
		}(s)
	}

	wg.Wait()

	rep := &Report{
		DNS: dnsMap,
		Protocols: ProtocolSuite{
			PortQuiz443:   port443,
			QUICCF443:     quicCF,
			DoQAdGuard853: doqAdGuard,
			DoHIP1111H2:   doh1111H2,
			DoHIP9999:     doh9999,
			DoHIP8888:     doh8888,
			DoHIPAdGuard:  dohAdGuard,
		},
		DPI: dpiMap,
	}
	sum := BuildDiagnosisSummary(rep)

	echDNS := ""
	if len(sum.WorkingBareIPDoH) > 0 {
		echDNS = sum.WorkingBareIPDoH[0]
	} else if len(sum.CleanTCP53Servers) > 0 {
		echDNS = "tcp://" + sum.CleanTCP53Servers[0] + ":53"
	} else if !sum.HTTPSRRStripped && strings.HasPrefix(dnsMap["udp53_8844_https_rr"].Verdict, "OK") {
		echDNS = "udp://8.8.4.4:53"
	}

	return &PreFlightResult{
		OK:                   true,
		QUICBlocked:          sum.QUICBlocked,
		DNSSpoofed:           sum.DNSSpoofed,
		HTTPSRRStripped:      sum.HTTPSRRStripped,
		SNIResetConfirmed:    sum.SNIResetConfirmed,
		AntiFragTrapDetected: sum.AntiFragTrapDetected,
		WorkingEvasions:      sum.WorkingEvasions,
		BestEvasionMethod:    sum.BestEvasionMethod,
		WorkingBareIPDoH:     sum.WorkingBareIPDoH,
		CleanTCP53Servers:    sum.CleanTCP53Servers,
		RecommendedEchDNS:    echDNS,
		ElapsedMs:            time.Since(start).Milliseconds(),
	}, nil
}
