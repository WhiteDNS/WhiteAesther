package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"whiteaesther/filternet/pkg/filternet"
)

type progressMsg struct {
	Type    string `json:"type"`
	Stage   string `json:"stage"`
	Percent int    `json:"percent"`
	Label   string `json:"label"`
}

type preFlightOutput struct {
	QuicBlocked       bool     `json:"quicBlocked"`
	SniResetConfirmed bool     `json:"sniResetConfirmed"`
	AntiFragTrap      bool     `json:"antiFragTrap"`
	TlsIntercepted    bool     `json:"tlsIntercepted"`
	DnsPoisoned       bool     `json:"dnsPoisoned"`
	HttpsRrStripped   bool     `json:"httpsRrStripped"`
	WorkingEvasions   []string `json:"workingEvasions"`
	BestEvasionMethod string   `json:"bestEvasionMethod"`
	BestEchDns        string   `json:"bestEchDns"`
	IspVerdict        string   `json:"ispVerdict"`
	ElapsedMs         int64    `json:"elapsedMs"`
}

type recommendationItem struct {
	Key    string `json:"key"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Action string `json:"action"`
	Value  string `json:"value"`
}

type diagSummaryOutput struct {
	Verdict            string   `json:"verdict"`
	HealthScore        int      `json:"healthScore"`
	CensorshipSeverity string   `json:"censorshipSeverity"`
	HeadlineEn         string   `json:"headlineEn"`
	HeadlineFa         string   `json:"headlineFa"`
	FindingsEn         []string `json:"findingsEn"`
	FindingsFa         []string `json:"findingsFa"`
	BestEvasionMethod  string   `json:"bestEvasionMethod"`
	RecommendedDns     string   `json:"recommendedDns"`
	QuicBlocked        bool     `json:"quicBlocked"`
	SniResetConfirmed  bool     `json:"sniResetConfirmed"`
	AntiFragTrap       bool     `json:"antiFragTrap"`
	DnsPoisoned        bool     `json:"dnsPoisoned"`
	HttpsRrStripped    bool     `json:"httpsRrStripped"`
}

type diagResultMsg struct {
	Type            string               `json:"type"`
	Summary         diagSummaryOutput    `json:"summary"`
	Recommendations []recommendationItem `json:"recommendations"`
	PreFlight       preFlightOutput      `json:"preFlight"`
	HtmlReport      string               `json:"htmlReport"`
}

func main() {
	showVersion := flag.Bool("version", false, "Print version and exit")
	modePreFlight := flag.Bool("preflight", false, "Run fast ISP pre-flight probe")
	modeDiagnose := flag.Bool("diagnose", false, "Run full or quick network diagnostics")
	region := flag.String("region", "auto", "Region config (auto, ir, global)")
	regionsDir := flag.String("regions-dir", "", "Directory containing bundled region JSON files")
	dnsIP := flag.String("dns", "", "Local DNS server IP")
	gatewayIP := flag.String("gateway", "", "Local gateway IP")
	lang := flag.String("lang", "en", "Report language (en or fa)")
	timeoutMs := flag.Int("timeout-ms", 5500, "Pre-flight timeout in milliseconds")
	quick := flag.Bool("quick", false, "Skip slow cloud/speedtest probes")
	redactIPs := flag.Bool("redact-ips", true, "Redact local and source IP addresses")
	flag.Parse()

	if *showVersion {
		fmt.Printf("filternet %s\n", filternet.Version)
		return
	}

	if !*modePreFlight && !*modeDiagnose {
		fmt.Fprintln(os.Stderr, "expected --version, --preflight, or --diagnose")
		os.Exit(2)
	}

	baseCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watchStdin(cancel)

	normRegion := resolveRegion(*region)
	regionJSON := loadBundledRegionJSON(*regionsDir, normRegion)

	if *modePreFlight {
		runPreFlightCLI(baseCtx, normRegion, regionJSON, *dnsIP, *gatewayIP, *timeoutMs)
		return
	}
	runDiagnoseCLI(baseCtx, normRegion, regionJSON, *dnsIP, *gatewayIP, *lang, *quick, *redactIPs)
}

func watchStdin(cancel context.CancelFunc) {
	// If stdin is a pipe closed by parent process death, cancel active probes cleanly.
	stat, err := os.Stdin.Stat()
	if err != nil || (stat.Mode()&os.ModeCharDevice) != 0 {
		return
	}
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		cancel()
	}()
}

func resolveRegion(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "ir", "iran":
		return "ir"
	case "global", "world":
		return "global"
	default:
		return "global"
	}
}

func loadBundledRegionJSON(dir, region string) []byte {
	if dir == "" {
		if exe, err := os.Executable(); err == nil {
			dir = filepath.Join(filepath.Dir(exe), "filternet")
		}
	}
	if dir == "" {
		return nil
	}
	candidates := []string{filepath.Join(dir, region+".json")}
	if region != "global" {
		candidates = append(candidates, filepath.Join(dir, "global.json"))
	}
	for _, p := range candidates {
		data, err := os.ReadFile(p)
		if err == nil && len(data) > 0 {
			return data
		}
	}
	return nil
}

func runPreFlightCLI(ctx context.Context, region string, regionJSON []byte, dnsIP, gatewayIP string, timeoutMs int) {
	if timeoutMs <= 0 {
		timeoutMs = 5500
	}
	pctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	res, err := filternet.RunPreFlight(pctx, filternet.Options{
		Region:                   region,
		RegionConfigJSON:         regionJSON,
		LocalDNS:                 dnsIP,
		LocalGateway:             gatewayIP,
		DisableRemoteRegionFetch: true,
		RedactIP:                 true,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "preflight failed: %v\n", err)
		os.Exit(1)
	}
	verdict := derivePreFlightVerdict(res)
	out := preFlightOutput{
		QuicBlocked:       res.QUICBlocked,
		SniResetConfirmed: res.SNIResetConfirmed,
		AntiFragTrap:      res.AntiFragTrapDetected,
		TlsIntercepted:    false,
		DnsPoisoned:       res.DNSSpoofed,
		HttpsRrStripped:   res.HTTPSRRStripped,
		WorkingEvasions:   nonNilSlice(res.WorkingEvasions),
		BestEvasionMethod: res.BestEvasionMethod,
		BestEchDns:        res.RecommendedEchDNS,
		IspVerdict:        verdict,
		ElapsedMs:         res.ElapsedMs,
	}
	writeJSONLine(os.Stdout, out)
}

func runDiagnoseCLI(ctx context.Context, region string, regionJSON []byte, dnsIP, gatewayIP, lang string, quick, redactIPs bool) {
	timeout := 95 * time.Second
	if quick {
		timeout = 45 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if lang != "fa" && lang != "en" {
		lang = "en"
	}

	var outMu sync.Mutex
	emit := func(v any) {
		outMu.Lock()
		defer outMu.Unlock()
		writeJSONLine(os.Stdout, v)
	}

	rep, err := filternet.Run(dctx, filternet.Options{
		Region:                   region,
		RegionConfigJSON:         regionJSON,
		Lang:                     lang,
		LocalDNS:                 dnsIP,
		LocalGateway:             gatewayIP,
		DisableRemoteRegionFetch: true,
		RedactIP:                 redactIPs,
		Quick:                    quick,
		SkipSpeedtest:            quick,
		OnProgress: func(p filternet.Progress) {
			emit(progressMsg{
				Type:    "progress",
				Stage:   p.Stage,
				Percent: p.Percent,
				Label:   p.Detail,
			})
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "diagnosis failed: %v\n", err)
		os.Exit(1)
	}

	htmlBytes, err := filternet.RenderHTMLBytes(rep)
	htmlStr := ""
	if err == nil {
		htmlStr = string(htmlBytes)
	}
	sum := rep.Summary
	echDNS := recommendedEchDns(rep)
	pf := preFlightOutput{
		QuicBlocked:       sum.QUICBlocked,
		SniResetConfirmed: sum.SNIResetConfirmed,
		AntiFragTrap:      sum.AntiFragTrapDetected,
		TlsIntercepted:    false,
		DnsPoisoned:       sum.DNSSpoofed,
		HttpsRrStripped:   sum.HTTPSRRStripped,
		WorkingEvasions:   nonNilSlice(sum.WorkingEvasions),
		BestEvasionMethod: sum.BestEvasionMethod,
		BestEchDns:        echDNS,
		IspVerdict:        sum.RootCauseVerdict,
	}
	out := diagResultMsg{
		Type: "result",
		Summary: diagSummaryOutput{
			Verdict:            sum.RootCauseVerdict,
			HealthScore:        sum.HealthScore,
			CensorshipSeverity: sum.CensorshipSeverity,
			HeadlineEn:         sum.HeadlineEN,
			HeadlineFa:         sum.HeadlineFA,
			FindingsEn:         nonNilSlice(sum.FindingsEN),
			FindingsFa:         nonNilSlice(sum.FindingsFA),
			BestEvasionMethod:  sum.BestEvasionMethod,
			RecommendedDns:     echDNS,
			QuicBlocked:        sum.QUICBlocked,
			SniResetConfirmed:  sum.SNIResetConfirmed,
			AntiFragTrap:       sum.AntiFragTrapDetected,
			DnsPoisoned:        sum.DNSSpoofed,
			HttpsRrStripped:    sum.HTTPSRRStripped,
		},
		Recommendations: buildRecommendations(&sum, echDNS),
		PreFlight:       pf,
		HtmlReport:      htmlStr,
	}
	emit(out)
}

func recommendedEchDns(rep *filternet.Report) string {
	sum := rep.Summary
	if len(sum.WorkingBareIPDoH) > 0 {
		return sum.WorkingBareIPDoH[0]
	}
	if len(sum.CleanTCP53Servers) > 0 {
		return "tcp://" + sum.CleanTCP53Servers[0] + ":53"
	}
	return sum.RecommendedDNS
}

func buildRecommendations(sum *filternet.DiagnosisSummary, echDNS string) []recommendationItem {
	var items []recommendationItem
	if sum.QUICBlocked {
		items = append(items, recommendationItem{
			Key:    "transport",
			Title:  "Prefer HTTP/2 (TCP)",
			Detail: "QUIC/UDP appears blocked on this network. Switching to MASQUE H2 avoids UDP timeouts.",
			Action: "masqueTransport",
			Value:  "h2",
		})
	}
	if sum.AntiFragTrapDetected {
		items = append(items, recommendationItem{
			Key:    "headerSplit",
			Title:  "Enable tight ClientHello splitting",
			Detail: "Anti-fragmentation behavior detected. Tight 2-5 byte ClientHello splits with 10-14ms delay work best.",
			Action: "fragmentPreset",
			Value:  "header-split",
		})
	} else if sum.SNIResetConfirmed {
		items = append(items, recommendationItem{
			Key:    "records",
			Title:  "Enable TLS record shaping",
			Detail: "TCP SNI resets detected. Splitting ClientHello into TLS records helps evade DPI.",
			Action: "fragmentPreset",
			Value:  "records",
		})
	}
	if echDNS != "" && (sum.DNSSpoofed || sum.HTTPSRRStripped || sum.DomainDoHBlocked) {
		items = append(items, recommendationItem{
			Key:    "echDns",
			Title:  "Use verified ECH DNS resolver",
			Detail: "DNS tampering or HTTPS RR stripping detected. Use a reachable resolver for ECH.",
			Action: "echResolver",
			Value:  echDNS,
		})
	}
	return nonNilRecs(items)
}

func derivePreFlightVerdict(res *filternet.PreFlightResult) string {
	switch {
	case res.AntiFragTrapDetected:
		return "ANTI_FRAG_TRAP"
	case res.SNIResetConfirmed && res.QUICBlocked:
		return "SNI_RESET_AND_QUIC_BLOCKED"
	case res.SNIResetConfirmed:
		return "SNI_RESET"
	case res.QUICBlocked:
		return "QUIC_BLOCKED"
	case res.DNSSpoofed:
		return "DNS_POISONED"
	default:
		return "CLEAN_OR_UNCLASSIFIED"
	}
}

func nonNilSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func nonNilRecs(in []recommendationItem) []recommendationItem {
	if in == nil {
		return []recommendationItem{}
	}
	return in
}

func writeJSONLine(w io.Writer, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	_, _ = w.Write(b)
	_, _ = w.Write([]byte("\n"))
}
