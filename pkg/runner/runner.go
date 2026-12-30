package runner

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mzack9999/gcache"
	"github.com/miekg/dns"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/blackrock"
	"github.com/projectdiscovery/clistats"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/mapcidr"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/privileges"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/naabu/v2/pkg/result/confidence"
	"github.com/projectdiscovery/naabu/v2/pkg/scan"
	"github.com/projectdiscovery/naabu/v2/pkg/utils/limits"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/uncover/sources/agent/shodanidb"
	iputil "github.com/projectdiscovery/utils/ip"
	sliceutil "github.com/projectdiscovery/utils/slice"
	"github.com/remeh/sizedwaitgroup"
)

// Runner is an instance of the port enumeration
// client used to orchestrate the whole process.
type Runner struct {
	options       *Options
	targetsFileMu sync.Mutex // guards targetsFile
	targetsFile   string
	scanner       *scan.Scanner
	limiter       rateLimiter
	wgscan        sizedwaitgroup.SizedWaitGroup
	dnsclient     *dnsx.DNSX
	stats         *clistats.Statistics
	streamChannel chan Target
	excludedIpsNP *networkpolicy.NetworkPolicy

	unique gcache.Cache[string, struct{}]

	stdin io.Reader // read instead of os.Stdin, unless nil

	// streamChannel can't be reopened, there is nothing to stream once it's closed
	closeStreamOnce sync.Once
	streamClosed    atomic.Bool

	outputStarted        atomic.Bool // the results were, or are being, reported
	outputReported       atomic.Bool // the results were reported, without errors
	verificationComplete atomic.Bool // the results only include verified ports

	outputProgress atomic.Int64 // increased while the results are being reported
}

type Target struct {
	Ip   string
	Cidr string
	Fqdn string
	Port string
}

// NewRunner creates a new runner struct instance by parsing
// the configuration options, configuring sources, reading lists, etc
func NewRunner(options *Options) (*Runner, error) {
	options.configureOutput()

	// automatically disable host discovery when less than two ports for scan are provided
	ports, err := ParsePorts(options)
	if err != nil {
		return nil, fmt.Errorf("could not parse ports: %s", err)
	}

	options.configureHostDiscovery(ports)

	// default to ipv4 if no ipversion was specified
	if len(options.IPVersion) == 0 {
		options.IPVersion = []string{scan.IPv4}
	}

	if options.Retries == 0 {
		options.Retries = DefaultRetriesSynScan
	}
	if options.ResumeCfg == nil {
		options.ResumeCfg = NewResumeCfg()
	}
	if options.Threads == 0 {
		options.Threads = DefaultThreadsNum
	}
	runner := &Runner{
		options: options,
	}

	dnsOptions := dnsx.DefaultOptions
	dnsOptions.MaxRetries = runner.options.Retries
	dnsOptions.Hostsfile = true
	if sliceutil.Contains(options.IPVersion, "6") {
		dnsOptions.QuestionTypes = append(dnsOptions.QuestionTypes, dns.TypeAAAA)
	}
	if len(runner.options.baseResolvers) > 0 {
		dnsOptions.BaseResolvers = runner.options.baseResolvers
	}
	dnsclient, err := dnsx.New(dnsOptions)
	if err != nil {
		return nil, err
	}
	runner.dnsclient = dnsclient

	excludedIps, err := runner.parseExcludedIps(options)
	if err != nil {
		return nil, err
	}

	if len(excludedIps) > 0 {
		excludedIpsNP, err := networkpolicy.New(networkpolicy.Options{
			DenyList: excludedIps,
		})
		if err != nil {
			return nil, err
		}
		runner.excludedIpsNP = excludedIpsNP
	}
	runner.streamChannel = make(chan Target)

	uniqueCache := gcache.New[string, struct{}](1500).Build()
	runner.unique = uniqueCache

	scanOpts := &scan.Options{
		Timeout:              options.GetTimeout(),
		Retries:              options.Retries,
		Rate:                 options.Rate,
		PortThreshold:        options.PortThreshold,
		ExcludeCdn:           options.ExcludeCDN,
		OutputCdn:            options.OutputCDN,
		ExcludedIps:          excludedIps,
		Proxy:                options.Proxy,
		ProxyAuth:            options.ProxyAuth,
		Stream:               options.Stream,
		OnReceive:            options.OnReceive,
		ScanType:             options.ScanType,
		NetworkPolicyOptions: options.NetworkPolicyOptions,
	}

	if scanOpts.OnReceive == nil {
		scanOpts.OnReceive = runner.onReceive
	}

	scanner, err := scan.NewScanner(scanOpts)
	if err != nil {
		return nil, err
	}
	runner.scanner = scanner

	runner.scanner.Ports = ports

	if options.EnableProgressBar {
		defaultOptions := &clistats.DefaultOptions
		defaultOptions.ListenPort = options.MetricsPort
		stats, err := clistats.NewWithOptions(context.Background(), defaultOptions)
		if err != nil {
			gologger.Warning().Msgf("Couldn't create progress engine: %s\n", err)
		} else {
			runner.stats = stats
		}
	}

	return runner, nil
}

func (r *Runner) onReceive(hostResult *result.HostResult) {
	if !ipMatchesIpVersions(hostResult.IP, r.options.IPVersion...) {
		return
	}

	dt, err := r.scanner.IPRanger.GetHostsByIP(hostResult.IP)
	if err != nil {
		return
	}

	// receive event has only one port
	for _, p := range hostResult.Ports {
		ipPort := net.JoinHostPort(hostResult.IP, fmt.Sprint(p.Port))
		if r.unique.Has(ipPort) {
			return
		}
	}

	// recover hostnames from ip:port combination
	for _, p := range hostResult.Ports {
		ipPort := net.JoinHostPort(hostResult.IP, fmt.Sprint(p.Port))
		if dtOthers, ok := r.scanner.IPRanger.Hosts.Get(ipPort); ok {
			if otherName, _, err := net.SplitHostPort(string(dtOthers)); err == nil {
				// replace bare ip:port with host
				for idx, ipCandidate := range dt {
					if iputil.IsIP(ipCandidate) {
						dt[idx] = otherName
					}
				}
			}
		}
		_ = r.unique.Set(ipPort, struct{}{})
	}

	// Skip immediate JSON/CSV output if nmap CLI is specified to postpone until after nmap integration
	if r.options.NmapCLI != "" && (r.options.JSON || r.options.CSV) {
		return
	}

	csvHeaderEnabled := true

	buffer := bytes.Buffer{}
	writer := csv.NewWriter(&buffer)
	for _, host := range dt {
		buffer.Reset()
		if host == "ip" {
			host = hostResult.IP
		}

		isCDNIP, cdnName, _ := r.scanner.CdnCheck(hostResult.IP)
		// console output
		if r.options.JSON || r.options.CSV {
			data := &Result{IP: hostResult.IP, TimeStamp: time.Now().UTC(), MacAddress: hostResult.MacAddress}
			if r.options.OutputCDN {
				data.IsCDNIP = isCDNIP
				data.CDNName = cdnName
			}
			if host != hostResult.IP {
				data.Host = host
			}
			for _, p := range hostResult.Ports {
				data.Port = p.Port
				data.Protocol = p.Protocol.String()
				//nolint
				data.TLS = p.TLS
				if r.options.JSON {
					b, err := data.JSON(r.options.ExcludeOutputFields)
					if err != nil {
						continue
					}
					buffer.Write([]byte(fmt.Sprintf("%s\n", b)))
				} else if r.options.CSV {
					if csvHeaderEnabled {
						writeCSVHeaders(data, writer, r.options.ExcludeOutputFields)
						csvHeaderEnabled = false
					}
					writeCSVRow(data, writer, r.options.ExcludeOutputFields)
				}
			}
		}
		if r.options.JSON {
			gologger.Silent().Msgf("%s", buffer.String())
		} else if r.options.CSV {
			writer.Flush()
			gologger.Silent().Msgf("%s", buffer.String())
		} else {
			for _, p := range hostResult.Ports {
				if r.options.OutputCDN && isCDNIP {
					gologger.Silent().Msgf("%s:%d [%s]\n", host, p.Port, cdnName)
				} else {
					gologger.Silent().Msgf("%s:%d\n", host, p.Port)
				}
			}
		}
	}
}

// RunEnumeration runs the ports enumeration flow on the targets specified.
//
// If pctx is cancelled it stops promptly and returns nil, without reporting the
// partial results: neither the output file is written nor OnResult is called.
// Callers interested in them, such as the CLI, may call ShowScanResultOnExit once
// it returned.
func (r *Runner) RunEnumeration(pctx context.Context) error {
	ctx, cancel := context.WithCancel(pctx)
	defer cancel()

	// the runner might have been used for another enumeration already
	r.outputStarted.Store(false)
	r.outputReported.Store(false)
	r.verificationComplete.Store(false)
	r.outputProgress.Store(0)

	if privileges.IsPrivileged && r.options.ScanType == SynScan {
		// Set values if those were specified via cli, errors are fatal
		if r.options.SourceIP != "" {
			err := r.SetSourceIP(r.options.SourceIP)
			if err != nil {
				return err
			}
		}
		if r.options.Interface != "" {
			err := r.SetInterface(r.options.Interface)
			if err != nil {
				return err
			}
		}
		if r.options.SourcePort != "" {
			err := r.SetSourcePort(r.options.SourcePort)
			if err != nil {
				return err
			}
		}
		r.BackgroundWorkers(ctx)
		// The caller is free to close the runner afterwards, the workers must not be
		// using it anymore.
		defer func() {
			cancel()
			r.scanner.StopWorkers()
		}()
	}

	var loadErr error // in stream mode, only read once loaded is closed
	loaded := make(chan struct{})
	// streamLoadError waits for the targets to be loaded in background and returns
	// the reason why they were not, unless it's that the scan was cancelled.
	streamLoadError := func() error {
		<-loaded
		if ctx.Err() != nil {
			return nil
		}
		return loadErr
	}

	if r.options.Stream {
		go func() {
			defer close(loaded)
			loadErr = r.loadContext(ctx)
		}()
		// Nobody receives the targets left once the scan is over. The caller is
		// free to close the runner afterwards, they must not be loading anymore.
		defer func() {
			cancel()
			<-loaded
		}()
	} else if err := r.loadContext(ctx); err != nil && ctx.Err() == nil {
		return err
	}

	// From here on, a cancelled scan returns without reporting its results: that's
	// up to the caller, see ShowScanResultOnExit.
	if ctx.Err() != nil {
		return nil
	}

	// automatically adjust rate limit if proxy is used
	if r.options.Proxy != "" {
		r.options.Rate = limits.RateLimitWithProxy(r.options.Rate)
	}

	if r.options.Rate <= 0 {
		r.options.Rate = 1
	}

	// Scan workers
	r.wgscan = sizedwaitgroup.New(scanConcurrency(r.options.Rate))
	r.limiter = newRateLimiter(ctx, r.options.Rate)

	shouldDiscoverHosts := r.options.shouldDiscoverHosts()
	shouldUseRawPackets := r.options.shouldUseRawPackets()

	if shouldDiscoverHosts && shouldUseRawPackets {
		// perform host discovery
		showHostDiscoveryInfo()
		r.scanner.ListenHandler.Phase.Set(scan.HostDiscovery)
		// shrinks the ips to the minimum amount of cidr
		_, targetsV4, targetsv6, _, err := r.GetTargetIps(r.getPreprocessedIps)
		if err != nil {
			return err
		}

		discoverCidr := func(cidr *net.IPNet) {
			for ip := range cidrIPs(cidr) {
				if ctx.Err() != nil {
					break
				}
				if r.excludedIpsNP == nil || r.excludedIpsNP.ValidateAddress(ip) {
					r.handleHostDiscovery(ctx, ip)
				}
			}
		}

		for _, target4 := range targetsV4 {
			if ctx.Err() != nil {
				break
			}
			discoverCidr(target4)
		}
		for _, target6 := range targetsv6 {
			if ctx.Err() != nil {
				break
			}
			discoverCidr(target6)
		}

		if r.options.WarmUpTime > 0 {
			sleepContext(ctx, time.Duration(r.options.WarmUpTime)*time.Second)
		}

		// the hosts found so far must neither be reported nor scanned
		if ctx.Err() != nil {
			return nil
		}

		// check if we should stop here or continue with full scan
		if r.options.OnlyHostDiscovery {
			r.reportOutputOnce(r.scanner.HostDiscoveryResults)
			return nil
		}
	}
	payload := r.options.ConnectPayload
	switch {
	case r.options.Stream && !r.options.Passive: // stream active
		showNetworkCapabilities(r.options)
		r.scanner.ListenHandler.Phase.Set(scan.Scan)

		handleStreamIp := func(target string, port *port.Port) bool {
			if r.scanner.ScanResults.HasSkipped(target) {
				return false
			}
			if r.options.PortThreshold > 0 && r.scanner.ScanResults.GetPortCount(target) >= r.options.PortThreshold {
				hosts, _ := r.scanner.IPRanger.GetHostsByIP(target)
				gologger.Info().Msgf("Skipping %s %v, Threshold reached \n", target, hosts)
				r.scanner.ScanResults.AddSkipped(target)
				return false
			}
			if shouldUseRawPackets {
				r.RawSocketEnumeration(ctx, target, port)
			} else {
				r.wgscan.Add()
				go r.handleHostPort(ctx, target, payload, port)
			}
			return true
		}

		for target, ok := r.nextTarget(ctx); ok; target, ok = r.nextTarget(ctx) {
			if err := r.scanner.IPRanger.Add(target.Cidr); err != nil {
				gologger.Warning().Msgf("Couldn't track %s in scan results: %s\n", target, err)
			}
			if _, cidr, err := net.ParseCIDR(target.Cidr); err == nil {
				for ip := range cidrIPs(cidr) {
					if ctx.Err() != nil {
						break
					}
					for _, port := range r.scanner.Ports {
						if ctx.Err() != nil || !handleStreamIp(ip, port) {
							break
						}
					}
				}
			} else if target.Ip != "" && target.Port != "" {
				pp, _ := strconv.Atoi(target.Port)
				handleStreamIp(target.Ip, &port.Port{Port: pp, Protocol: protocol.TCP})
			}
		}
		r.wgscan.Wait()

		// a scan without all of its targets must not be reported as a complete one
		if err := streamLoadError(); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}

		r.reportOutputOnce(r.scanner.ScanResults)
		return nil
	case r.options.Stream && r.options.Passive: // stream passive
		showNetworkCapabilities(r.options)
		// create retryablehttp instance
		httpClient := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
		r.scanner.ListenHandler.Phase.Set(scan.Scan)
		for target, ok := r.nextTarget(ctx); ok; target, ok = r.nextTarget(ctx) {
			if err := r.scanner.IPRanger.Add(target.Cidr); err != nil {
				gologger.Warning().Msgf("Couldn't track %s in scan results: %s\n", target, err)
			}
			_, cidr, err := net.ParseCIDR(target.Cidr)
			if err != nil {
				continue
			}
			for ip := range cidrIPs(cidr) {
				if ctx.Err() != nil {
					break
				}
				r.wgscan.Add()
				go func(ip string) {
					defer r.wgscan.Done()

					// obtain ports from shodan idb
					shodanURL := fmt.Sprintf(shodanidb.URL, url.QueryEscape(ip))
					request, err := retryablehttp.NewRequest(http.MethodGet, shodanURL, nil)
					if err != nil {
						gologger.Warning().Msgf("Couldn't create http request for %s: %s\n", ip, err)
						return
					}
					request = request.WithContext(ctx)
					if !r.takeToken(ctx) {
						return
					}
					response, err := httpClient.Do(request)
					if err != nil {
						gologger.Warning().Msgf("Couldn't retrieve http response for %s: %s\n", ip, err)
						return
					}
					if response.StatusCode != http.StatusOK {
						gologger.Warning().Msgf("Couldn't retrieve data for %s, server replied with status code: %d\n", ip, response.StatusCode)
						return
					}

					// unmarshal the response
					data := &shodanidb.ShodanResponse{}
					if err := json.NewDecoder(response.Body).Decode(data); err != nil {
						gologger.Warning().Msgf("Couldn't unmarshal json data for %s: %s\n", ip, err)
						return
					}

					var passivePorts []*port.Port
					for _, p := range data.Ports {
						pp := &port.Port{Port: p, Protocol: protocol.TCP}
						passivePorts = append(passivePorts, pp)
					}

					filteredPorts, err := excludePorts(r.options, passivePorts)
					if err != nil {
						gologger.Warning().Msgf("Couldn't exclude ports for %s: %s\n", ip, err)
						return
					}
					for _, p := range filteredPorts {
						r.scanner.ScanResults.AddPort(ip, p)
						// ignore OnReceive when verification is enabled
						if r.options.Verify {
							continue
						}
						if r.scanner.OnReceive != nil {
							r.scanner.OnReceive(&result.HostResult{IP: ip, Ports: []*port.Port{p}})
						}

					}
				}(ip)
			}
		}
		r.wgscan.Wait()

		// a scan without all of its targets must not be reported as a complete one
		if err := streamLoadError(); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}

		// Validate the hosts if the user has asked for second step validation
		if r.options.Verify {
			r.connectVerification(ctx)
			// the ports found so far must not be reported without being verified
			if ctx.Err() != nil {
				return nil
			}
		}

		// handle nmap first to integrate service information
		if err := r.handleNmapContext(ctx); err != nil {
			return err
		}

		if ctx.Err() != nil {
			return nil
		}

		// then handle output with enhanced service information
		r.reportOutputOnce(r.scanner.ScanResults)
		return nil
	default:
		showNetworkCapabilities(r.options)

		ipsCallback := r.getPreprocessedIps
		if shouldDiscoverHosts && shouldUseRawPackets {
			ipsCallback = r.getHostDiscoveryIps
		}

		// shrinks the ips to the minimum amount of cidr
		targets, targetsV4, targetsv6, targetsWithPort, err := r.GetTargetIps(ipsCallback)
		if err != nil {
			return err
		}
		var targetsCount, portsCount, targetsWithPortCount uint64
		for _, target := range append(targetsV4, targetsv6...) {
			if target == nil {
				continue
			}
			targetsCount += mapcidr.AddressCountIpnet(target)
		}
		portsCount = uint64(len(r.scanner.Ports))
		targetsWithPortCount = uint64(len(targetsWithPort))

		r.scanner.ListenHandler.Phase.Set(scan.Scan)
		Range := targetsCount * portsCount
		if r.options.EnableProgressBar {
			r.stats.AddStatic("ports", portsCount)
			r.stats.AddStatic("hosts", targetsCount)
			r.stats.AddStatic("retries", r.options.Retries)
			r.stats.AddStatic("startedAt", time.Now())
			r.stats.AddCounter("packets", uint64(0))
			r.stats.AddCounter("errors", uint64(0))
			r.stats.AddCounter("total", Range*uint64(r.options.Retries)+targetsWithPortCount)
			r.stats.AddStatic("hosts_with_port", targetsWithPortCount)
			if err := r.stats.Start(); err != nil {
				gologger.Warning().Msgf("Couldn't start statistics: %s\n", err)
			}
		}

		// A resumed scan starts from the saved index: it must only be advanced once
		// the target it refers to was either probed or skipped on purpose.
		saveProgress := func(index int64) {
			r.options.ResumeCfg.Lock()
			defer r.options.ResumeCfg.Unlock()

			r.options.ResumeCfg.Index = index
		}

		// Retries are performed regardless of the previous scan results due to network unreliability
		for currentRetry := 0; currentRetry < r.options.Retries; currentRetry++ {
			if ctx.Err() != nil {
				break
			}

			if currentRetry < r.options.ResumeCfg.Retry {
				gologger.Debug().Msgf("Skipping Retry: %d\n", currentRetry)
				continue
			}

			// Use current time as seed
			currentSeed := time.Now().UnixNano()
			r.options.ResumeCfg.RLock()
			if r.options.ResumeCfg.Seed > 0 {
				currentSeed = r.options.ResumeCfg.Seed
			}
			r.options.ResumeCfg.RUnlock()

			// keep track of current retry and seed for resume
			r.options.ResumeCfg.Lock()
			r.options.ResumeCfg.Retry = currentRetry
			r.options.ResumeCfg.Seed = currentSeed
			r.options.ResumeCfg.Unlock()

			b := blackrock.New(int64(Range), currentSeed)
			for index := int64(0); index < int64(Range); index++ {
				if ctx.Err() != nil {
					break
				}

				xxx := b.Shuffle(index)
				ipIndex := xxx / int64(portsCount)
				portIndex := int(xxx % int64(portsCount))
				ip := r.PickIP(targets, ipIndex)

				if r.excludedIpsNP != nil && !r.excludedIpsNP.ValidateAddress(ip) {
					continue
				}

				port := r.PickPort(portIndex)

				r.options.ResumeCfg.RLock()
				resumeCfgIndex := r.options.ResumeCfg.Index
				r.options.ResumeCfg.RUnlock()
				if index < resumeCfgIndex {
					gologger.Debug().Msgf("Skipping \"%s:%d\": Resume - Port scan already completed\n", ip, port.Port)
					continue
				}

				if r.scanner.ScanResults.HasSkipped(ip) {
					saveProgress(index)
					continue
				}
				if r.options.PortThreshold > 0 && r.scanner.ScanResults.GetPortCount(ip) >= r.options.PortThreshold {
					hosts, _ := r.scanner.IPRanger.GetHostsByIP(ip)
					gologger.Info().Msgf("Skipping %s %v, Threshold reached \n", ip, hosts)
					r.scanner.ScanResults.AddSkipped(ip)
					saveProgress(index)
					continue
				}

				// connect scan
				if shouldUseRawPackets {
					r.RawSocketEnumeration(ctx, ip, port)
					// the packet might not have been sent
					if ctx.Err() != nil {
						break
					}
					saveProgress(index)
				} else if r.shouldProbe(ip, port) {
					r.wgscan.Add()
					if !r.takeToken(ctx) {
						r.wgscan.Done()
						break
					}
					saveProgress(index)
					go r.connectHostPort(ctx, ip, payload, port)
				} else {
					saveProgress(index)
				}
				if r.options.EnableProgressBar {
					r.stats.IncrementCounter("packets", 1)
				}
			}

			// handle the ip:port combination
			for _, targetWithPort := range targetsWithPort {
				if ctx.Err() != nil {
					break
				}

				ip, p, err := net.SplitHostPort(targetWithPort)
				if err != nil {
					gologger.Debug().Msgf("Skipping %s: %v\n", targetWithPort, err)
					continue
				}

				// naive port find
				pp, err := strconv.Atoi(p)
				if err != nil {
					gologger.Debug().Msgf("Skipping %s, could not cast port %s: %v\n", targetWithPort, p, err)
					continue
				}
				var portWithMetadata = port.Port{
					Port:     pp,
					Protocol: protocol.TCP,
				}

				// connect scan
				if shouldUseRawPackets {
					r.RawSocketEnumeration(ctx, ip, &portWithMetadata)
				} else {
					r.wgscan.Add()
					go r.handleHostPort(ctx, ip, payload, &portWithMetadata)
				}
				if r.options.EnableProgressBar {
					r.stats.IncrementCounter("packets", 1)
				}
			}

			r.wgscan.Wait()

			// stop before the resume cfg is reset, as it's saved upon cancellation
			if ctx.Err() != nil {
				break
			}

			r.options.ResumeCfg.Lock()
			if r.options.ResumeCfg.Seed > 0 {
				r.options.ResumeCfg.Seed = 0
			}
			if r.options.ResumeCfg.Index > 0 {
				// zero also the current index as we are restarting the scan
				r.options.ResumeCfg.Index = 0
			}
			r.options.ResumeCfg.Unlock()
		}

		warmUpTime := 2 * time.Second
		if r.options.WarmUpTime > 0 {
			warmUpTime = time.Duration(r.options.WarmUpTime) * time.Second
		}

		sleepContext(ctx, warmUpTime)

		r.scanner.ListenHandler.Phase.Set(scan.Done)

		if ctx.Err() != nil {
			return nil
		}

		// Validate the hosts if the user has asked for second step validation
		if r.options.Verify {
			r.connectVerification(ctx)
			// the ports found so far must not be reported without being verified
			if ctx.Err() != nil {
				return nil
			}
		}

		// handle nmap first to integrate service information
		if err := r.handleNmapContext(ctx); err != nil {
			return err
		}

		if ctx.Err() != nil {
			return nil
		}

		// then handle output with enhanced service information
		r.reportOutputOnce(r.scanner.ScanResults)
		return nil
	}
}

// nextTarget returns the next target to stream, or false if there are no more
// targets or ctx is done.
func (r *Runner) nextTarget(ctx context.Context) (Target, bool) {
	select {
	case <-ctx.Done():
		return Target{}, false
	case target, ok := <-r.streamChannel:
		return target, ok
	}
}

func (r *Runner) getHostDiscoveryIps() (ips []*net.IPNet, ipsWithPort []string) {
	for ip := range r.scanner.HostDiscoveryResults.GetIPs() {
		ips = append(ips, iputil.ToCidr(string(ip)))
	}

	r.scanner.IPRanger.Hosts.Scan(func(ip, _ []byte) error {
		// ips with port are ignored during host discovery phase
		if cidr := iputil.ToCidr(string(ip)); cidr == nil {
			ipsWithPort = append(ipsWithPort, string(ip))
		}
		return nil
	})

	return
}

func (r *Runner) getPreprocessedIps() (cidrs []*net.IPNet, ipsWithPort []string) {
	r.scanner.IPRanger.Hosts.Scan(func(ip, _ []byte) error {
		if cidr := iputil.ToCidr(string(ip)); cidr != nil {
			cidrs = append(cidrs, cidr)
		} else {
			ipsWithPort = append(ipsWithPort, string(ip))
		}

		return nil
	})
	return
}

func (r *Runner) GetTargetIps(ipsCallback func() ([]*net.IPNet, []string)) (targets, targetsV4, targetsV6 []*net.IPNet, targetsWithPort []string, err error) {
	targets, targetsWithPort = ipsCallback()

	// shrinks the ips to the minimum amount of cidr
	targetsV4, targetsV6 = mapcidr.CoalesceCIDRs(targets)
	if len(targetsV4) == 0 && len(targetsV6) == 0 && len(targetsWithPort) == 0 {
		return nil, nil, nil, nil, errors.New("no valid ipv4 or ipv6 targets were found")
	}

	targets = make([]*net.IPNet, 0, len(targets))
	if r.options.ShouldScanIPv4() {
		targets = append(targets, targetsV4...)
	} else {
		targetsV4 = make([]*net.IPNet, 0)
	}

	if r.options.ShouldScanIPv6() {
		targets = append(targets, targetsV6...)
	} else {
		targetsV6 = make([]*net.IPNet, 0)
	}

	return targets, targetsV4, targetsV6, targetsWithPort, nil
}

// ShowScanResultOnExit reports the partial results of a cancelled enumeration. It
// must only be called once RunEnumeration returned.
//
// Results that were already reported are not reported again. The ports found are
// not reported at all if they had to be verified, but that didn't complete. As it
// has to be quick, nmap is not executed: the only service information available is
// the one integrated before the cancellation.
func (r *Runner) ShowScanResultOnExit() {
	if r.options.OnlyHostDiscovery {
		r.reportOutputOnce(r.scanner.HostDiscoveryResults)
		return
	}

	if r.options.Verify && !r.verificationComplete.Load() {
		// warnings are not shown by default
		gologger.Info().Msgf("The ports found are not shown: their verification did not complete\n")
		return
	}

	r.reportOutputOnce(r.scanner.ScanResults)
}

// ResultsReported returns whether the results of the last enumeration were reported,
// either by the enumeration itself or by ShowScanResultOnExit. They were not if it's still
// in progress, nor if it wasn't possible to write all of them to the output file.
func (r *Runner) ResultsReported() bool {
	return r.outputReported.Load()
}

// OutputProgress returns a number that changes as long as the results of the last
// enumeration are being reported. There is no way to tell how long that takes, as it depends
// on how many they are, on OnResult and on who reads the logs: if the number stays the same
// for a while then one of them is likely blocked. It can be called at any time.
func (r *Runner) OutputProgress() int64 {
	return r.outputProgress.Load()
}

// reportOutputOnce reports the results of the current enumeration, unless it was
// already attempted. The output file would be replaced, and OnResult called again.
func (r *Runner) reportOutputOnce(results *result.Result) {
	if !r.outputStarted.CompareAndSwap(false, true) {
		return
	}
	// the errors were already logged
	if err := r.handleOutput(results); err == nil {
		r.outputReported.Store(true)
	}
}

// Close runner instance
func (r *Runner) Close() error {
	if err := r.CleanupTargetsFile(); err != nil {
		return err
	}
	if err := r.scanner.IPRanger.Hosts.Close(); err != nil {
		return err
	}
	if r.options.EnableProgressBar {
		if err := r.stats.Stop(); err != nil {
			return err
		}
	}
	if r.scanner != nil {
		if err := r.scanner.Close(); err != nil {
			return err
		}
	}
	if r.limiter != nil {
		r.limiter.Stop()
	}
	if r.options.OnClose != nil {
		r.options.OnClose()
	}

	return nil
}

// PickIP randomly
func (r *Runner) PickIP(targets []*net.IPNet, index int64) string {
	for _, target := range targets {
		subnetIpsCount := int64(mapcidr.AddressCountIpnet(target))
		if index < subnetIpsCount {
			return r.PickSubnetIP(target, index)
		}
		index -= subnetIpsCount
	}

	return ""
}

func (r *Runner) PickSubnetIP(network *net.IPNet, index int64) string {
	ipInt, bits, err := mapcidr.IPToInteger(network.IP)
	if err != nil {
		gologger.Warning().Msgf("%s\n", err)
		return ""
	}
	subnetIpInt := big.NewInt(0).Add(ipInt, big.NewInt(index))
	ip := mapcidr.IntegerToIP(subnetIpInt, bits)
	return ip.String()
}

// cidrIPs iterates over all the ips of a network. Unlike the streams of mapcidr,
// it doesn't leak a goroutine if the iteration is interrupted.
func cidrIPs(network *net.IPNet) iter.Seq[string] {
	return func(yield func(string) bool) {
		for ip := network.IP; network.Contains(ip); {
			if !yield(ip.String()) {
				return
			}
			next := mapcidr.GetNextIP(ip)
			// there is nothing after the highest address
			if next.Equal(ip) {
				return
			}
			ip = next
		}
	}
}

func (r *Runner) PickPort(index int) *port.Port {
	return r.scanner.Ports[index]
}

// rateInterval returns the time between two tokens in order to release at most
// rate tokens per second. Rates that are not positive are treated as one.
func rateInterval(rate int) time.Duration {
	if rate <= 0 {
		return time.Second
	}

	perSecond := time.Duration(rate)
	// one nanosecond is the shortest possible interval
	if perSecond >= time.Second {
		return time.Nanosecond
	}

	// round up, truncating would exceed the configured rate
	return (time.Second + perSecond - 1) / perSecond
}

// ConnectVerification connects to the ports found and drops the closed ones
func (r *Runner) ConnectVerification() {
	r.connectVerification(context.Background())
}

// connectVerification is like ConnectVerification, but it gives up as soon as ctx
// is done. The results are left untouched in that case, as the ports that were
// not verified yet can't be told apart from the closed ones.
func (r *Runner) connectVerification(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}

	// late responses must not add unverified ports to the results
	r.scanner.ListenHandler.Phase.Set(scan.Done)

	if ctx.Err() != nil {
		return
	}

	limiter := newRateLimiter(ctx, r.options.Rate)
	defer limiter.Stop()

	// collect the hosts upfront, the scan results are locked while iterating
	var hostResults []*result.HostResult
	for hostResult := range r.scanner.ScanResults.GetIPsPorts() {
		// skip low confidence
		if hostResult.Confidence == confidence.Low {
			continue
		}
		hostResults = append(hostResults, hostResult)
	}

	verifiedResult := result.NewResult()

	swg := sizedwaitgroup.New(scanConcurrency(r.options.Rate))
	for _, hostResult := range hostResults {
		if ctx.Err() != nil {
			break
		}
		if err := swg.AddWithContext(ctx); err != nil {
			break
		}
		go func(hostResult *result.HostResult) {
			defer swg.Done()

			var verifiedPorts []*port.Port
			for _, p := range hostResult.Ports {
				if !limiter.TakeContext(ctx) {
					return
				}
				verifiedPorts = append(verifiedPorts, r.scanner.ConnectVerify(hostResult.IP, []*port.Port{p})...)
			}
			if ctx.Err() != nil {
				return
			}
			verifiedResult.SetPorts(hostResult.IP, verifiedPorts)
		}(hostResult)
	}

	swg.Wait()

	if ctx.Err() != nil {
		return
	}

	r.scanner.ScanResults.Replace(verifiedResult)
	r.verificationComplete.Store(true)
}

func (r *Runner) BackgroundWorkers(ctx context.Context) {
	r.scanner.StartWorkers(ctx)
}

func (r *Runner) RawSocketHostDiscovery(ip string) {
	r.handleHostDiscovery(context.Background(), ip)
}

func (r *Runner) RawSocketEnumeration(ctx context.Context, ip string, p *port.Port) {
	select {
	case <-ctx.Done():
		return
	default:
		// performs cdn/waf scan exclusions checks
		if !r.canIScanIfCDN(ip, p) {
			gologger.Debug().Msgf("Skipping cdn target: %s:%d\n", ip, p.Port)
			return
		}

		if r.scanner.ScanResults.IPHasPort(ip, p) {
			return
		}

		// the scan might have been cancelled while waiting
		if !r.takeToken(ctx) {
			return
		}

		switch p.Protocol {
		case protocol.TCP:
			r.scanner.EnqueueTCP(ip, scan.Syn, p)
		case protocol.UDP:
			r.scanner.EnqueueUDP(ip, p)
		}
	}
}

// check if an ip can be scanned in case CDN/WAF exclusions are enabled
func (r *Runner) canIScanIfCDN(host string, port *port.Port) bool {
	// if CDN ips are not excluded all scans are allowed
	if !r.options.ExcludeCDN {
		return true
	}

	// if exclusion is enabled, but the ip is not part of the CDN/WAF ips range we can scan
	if ok, _, err := r.scanner.CdnCheck(host); err == nil && !ok {
		return true
	}

	// If the cdn is part of the CDN ips range - only ports 80 and 443 are allowed
	return port.Port == 80 || port.Port == 443
}

// shouldProbe checks if a port is neither excluded nor already known to be open
func (r *Runner) shouldProbe(host string, p *port.Port) bool {
	// performs cdn scan exclusions checks
	if !r.canIScanIfCDN(host, p) {
		gologger.Debug().Msgf("Skipping cdn target: %s:%d\n", host, p.Port)
		return false
	}

	return !r.scanner.ScanResults.IPHasPort(host, p)
}

// handleHostPort waits for a token and connects to a port, unless ctx is done
// earlier. It releases the slot of wgscan acquired by the caller.
func (r *Runner) handleHostPort(ctx context.Context, host, payload string, p *port.Port) {
	if ctx.Err() != nil || !r.shouldProbe(host, p) || !r.takeToken(ctx) {
		r.wgscan.Done()
		return
	}

	r.connectHostPort(ctx, host, payload, p)
}

// connectHostPort connects to a port, the caller must have acquired a slot of
// wgscan, released here, and taken a token.
//
// It deliberately doesn't give up if the scan was cancelled after the token was
// granted: the progress already includes this port, resuming would skip it. In stream
// mode, which can't be resumed, there is no reason to wait for the connection instead.
func (r *Runner) connectHostPort(ctx context.Context, host, payload string, p *port.Port) {
	defer r.wgscan.Done()

	var (
		open bool
		err  error
	)
	if r.options.Stream {
		open, err = r.scanner.ConnectPortContext(ctx, host, payload, p, r.options.GetTimeout())
	} else {
		open, err = r.scanner.ConnectPort(host, payload, p, r.options.GetTimeout())
	}
	if open && err == nil {
		r.scanner.ScanResults.AddPort(host, p)
		// ignore OnReceive when verification is enabled
		if r.options.Verify {
			return
		}
		if r.scanner.OnReceive != nil {
			r.scanner.OnReceive(&result.HostResult{IP: host, Ports: []*port.Port{p}})
		}
	}
}

func (r *Runner) handleHostDiscovery(ctx context.Context, host string) {
	if !r.takeToken(ctx) {
		return
	}
	// Pings
	// - Icmp Echo Request
	if r.options.IcmpEchoRequestProbe {
		r.scanner.EnqueueICMP(host, scan.IcmpEchoRequest)
	}
	// - Icmp Timestamp Request
	if r.options.IcmpTimestampRequestProbe {
		r.scanner.EnqueueICMP(host, scan.IcmpTimestampRequest)
	}
	// - Icmp Netmask Request
	if r.options.IcmpAddressMaskRequestProbe {
		r.scanner.EnqueueICMP(host, scan.IcmpAddressMaskRequest)
	}
	// ARP scan
	if r.options.ArpPing {
		r.scanner.EnqueueEthernet(host, scan.Arp)
	}
	// Syn Probes
	if len(r.options.TcpSynPingProbes) > 0 {
		ports, _ := parsePortsSlice(r.options.TcpSynPingProbes)
		r.scanner.EnqueueTCP(host, scan.Syn, ports...)
	}
	// Ack Probes
	if len(r.options.TcpAckPingProbes) > 0 {
		ports, _ := parsePortsSlice(r.options.TcpAckPingProbes)
		r.scanner.EnqueueTCP(host, scan.Ack, ports...)
	}
	// IPv6-ND (for now we broadcast ICMPv6 to ff02::1)
	if r.options.IPv6NeighborDiscoveryPing {
		r.scanner.EnqueueICMP("ff02::1", scan.Ndp)
	}
}

func (r *Runner) SetSourceIP(sourceIP string) error {
	ip := net.ParseIP(sourceIP)
	if ip == nil {
		return errors.New("invalid source ip")
	}

	switch {
	case iputil.IsIPv4(sourceIP):
		r.scanner.ListenHandler.SourceIp4 = ip
	case iputil.IsIPv6(sourceIP):
		r.scanner.ListenHandler.SourceIP6 = ip
	default:
		return errors.New("invalid ip type")
	}

	return nil
}

func (r *Runner) SetSourcePort(sourcePort string) error {
	isValidPort := iputil.IsPort(sourcePort)
	if !isValidPort {
		return errors.New("invalid source port")
	}

	port, err := strconv.Atoi(sourcePort)
	if err != nil {
		return err
	}

	r.scanner.ListenHandler.Port = port

	return nil
}

func (r *Runner) SetInterface(interfaceName string) error {
	networkInterface, err := net.InterfaceByName(r.options.Interface)
	if err != nil {
		return err
	}

	r.scanner.NetworkInterface = networkInterface
	r.scanner.ListenHandler.SourceHW = networkInterface.HardwareAddr
	return nil
}

// handleOutput reports the results. The errors that prevent any of them from being part of
// the output file are logged, the first one is returned too.
//
// The output file is neither created nor changed until all of them are ready to be written:
// OnResult and the logs can take an arbitrary amount of time, in which the process might be
// forced to exit.
func (r *Runner) handleOutput(scanResults *result.Result) error {
	var (
		output  = r.options.Output
		fileBuf bytes.Buffer // what the output file is going to contain
		fileErr error        // the first one, fileBuf is not complete
	)
	r.outputProgress.Add(1)

	if r.options.Verify {
		for hostResult := range scanResults.GetIPsPorts() {
			r.outputProgress.Add(1)
			r.scanner.OnReceive(hostResult)
		}
	}

	if output != "" {
		// create path if not existing
		outputFolder := filepath.Dir(output)
		if mkdirErr := os.MkdirAll(outputFolder, 0700); mkdirErr != nil {
			gologger.Error().Msgf("Could not create output folder %s: %s\n", outputFolder, mkdirErr)
			return mkdirErr
		}
	}
	csvFileHeaderEnabled := true

	switch {
	case scanResults.HasIPsPorts():
		for hostResult := range scanResults.GetIPsPorts() {
			// looking for its mac address might have taken a while
			r.outputProgress.Add(1)

			dt, err := r.scanner.IPRanger.GetHostsByIP(hostResult.IP)
			if err != nil {
				continue
			}

			if !ipMatchesIpVersions(hostResult.IP, r.options.IPVersion...) {
				continue
			}

			// recover hostnames from ip:port combination
			for _, p := range hostResult.Ports {
				ipPort := net.JoinHostPort(hostResult.IP, fmt.Sprint(p.Port))
				if dtOthers, ok := r.scanner.IPRanger.Hosts.Get(ipPort); ok {
					if otherName, _, err := net.SplitHostPort(string(dtOthers)); err == nil {
						// replace bare ip:port with host
						for idx, ipCandidate := range dt {
							if iputil.IsIP(ipCandidate) {
								dt[idx] = otherName
							}
						}
					}
				}
			}

			buffer := bytes.Buffer{}
			for _, host := range dt {
				buffer.Reset()
				if host == "ip" {
					host = hostResult.IP
				}
				isCDNIP, cdnName, _ := r.scanner.CdnCheck(hostResult.IP)
				gologger.Info().Msgf("Found %d ports on host %s (%s)\n", len(hostResult.Ports), host, hostResult.IP)

				// console output
				if r.options.JSON || r.options.CSV {
					for _, p := range hostResult.Ports {
						data := &Result{IP: hostResult.IP, TimeStamp: time.Now().UTC(), MacAddress: hostResult.MacAddress}
						if r.options.OutputCDN {
							data.IsCDNIP = isCDNIP
							data.CDNName = cdnName
						}
						if host != hostResult.IP {
							data.Host = host
						}
						data.Port = p.Port
						data.Protocol = p.Protocol.String()
						//nolint
						data.TLS = p.TLS

						// copy service information if available
						if p.Service != nil {
							data.DeviceType = p.Service.DeviceType
							data.ExtraInfo = p.Service.ExtraInfo
							data.HighVersion = p.Service.HighVersion
							data.Hostname = p.Service.Hostname
							data.LowVersion = p.Service.LowVersion
							data.Method = p.Service.Method
							data.Name = p.Service.Name
							data.OSType = p.Service.OSType
							data.Product = p.Service.Product
							data.Proto = p.Service.Proto
							data.RPCNum = p.Service.RPCNum
							data.ServiceFP = p.Service.ServiceFP
							data.Tunnel = p.Service.Tunnel
							data.Version = p.Service.Version
							data.Confidence = p.Service.Confidence
						}
						if r.options.JSON {
							b, err := data.JSON(r.options.ExcludeOutputFields)
							if err != nil {
								continue
							}
							buffer.Write([]byte(fmt.Sprintf("%s\n", b)))
						} else if r.options.CSV {
							writer := csv.NewWriter(&buffer)
							if csvFileHeaderEnabled {
								writeCSVHeaders(data, writer, r.options.ExcludeOutputFields)
								csvFileHeaderEnabled = false
							}
							writeCSVRow(data, writer, r.options.ExcludeOutputFields)
						}
					}
				}

				if r.options.JSON {
					gologger.Silent().Msgf("%s", buffer.String())
				} else if r.options.CSV {
					writer := csv.NewWriter(&buffer)
					writer.Flush()
					gologger.Silent().Msgf("%s", buffer.String())
				}

				// file output
				if output != "" {
					if r.options.JSON {
						err = WriteJSONOutputWithMac(host, hostResult.IP, hostResult.MacAddress, hostResult.Ports, r.options.OutputCDN, isCDNIP, cdnName, r.options.ExcludeOutputFields, &fileBuf)
					} else if r.options.CSV {
						err = WriteCsvOutputWithMac(host, hostResult.IP, hostResult.MacAddress, hostResult.Ports, r.options.OutputCDN, isCDNIP, cdnName, csvFileHeaderEnabled, r.options.ExcludeOutputFields, &fileBuf)
					} else {
						err = WriteHostOutput(host, hostResult.Ports, r.options.OutputCDN, cdnName, &fileBuf)
					}
					if err != nil {
						gologger.Error().Msgf("Could not write results to file %s for %s: %s\n", output, host, err)
						if fileErr == nil {
							fileErr = err
						}
					}
				}

				if r.options.OnResult != nil {
					r.options.OnResult(&result.HostResult{Host: host, IP: hostResult.IP, Ports: hostResult.Ports})
				}
				r.outputProgress.Add(1)
			}
			csvFileHeaderEnabled = false
		}
	case scanResults.HasIPS():
		for hostIP := range scanResults.GetIPs() {
			r.outputProgress.Add(1)

			dt, err := r.scanner.IPRanger.GetHostsByIP(hostIP)
			if err != nil {
				continue
			}
			if !ipMatchesIpVersions(hostIP, r.options.IPVersion...) {
				continue
			}

			for _, host := range dt {
				if host == "ip" {
					host = hostIP
				}
				isCDNIP, cdnName, _ := r.scanner.CdnCheck(hostIP)
				gologger.Info().Msgf("Found alive host %s (%s)\n", host, hostIP)

				var macAddress string
				if parsedIP := net.ParseIP(hostIP); parsedIP != nil && parsedIP.IsPrivate() {
					if mac, err := result.GetMacAddress(hostIP); err == nil {
						macAddress = mac
					}
				}
				data := &Result{IP: hostIP, TimeStamp: time.Now().UTC(), MacAddress: macAddress}
				if r.options.OutputCDN {
					data.IsCDNIP = isCDNIP
					data.CDNName = cdnName
				}
				if host != hostIP {
					data.Host = host
				}

				// the functions used for the ports don't write anything without them
				buffer := bytes.Buffer{}
				switch {
				case r.options.JSON:
					b, err := data.JSON(r.options.ExcludeOutputFields)
					if err != nil {
						gologger.Error().Msgf("Could not encode the result of %s: %s\n", host, err)
						if fileErr == nil {
							fileErr = err
						}
						break
					}
					buffer.Write(append(b, '\n'))
				case r.options.CSV:
					writer := csv.NewWriter(&buffer)
					if csvFileHeaderEnabled {
						writeCSVHeaders(data, writer, r.options.ExcludeOutputFields)
						csvFileHeaderEnabled = false
					}
					writeCSVRow(data, writer, r.options.ExcludeOutputFields)
					writer.Flush()
				case r.options.OutputCDN && isCDNIP && cdnName != "":
					_, _ = fmt.Fprintf(&buffer, "%s [%s]\n", host, cdnName)
				default:
					_, _ = fmt.Fprintf(&buffer, "%s\n", host)
				}

				// console output
				if buffer.Len() > 0 {
					gologger.Silent().Msgf("%s", buffer.String())
				}
				// file output
				if output != "" {
					fileBuf.Write(buffer.Bytes())
				}

				if r.options.OnResult != nil {
					r.options.OnResult(&result.HostResult{Host: host, IP: hostIP})
				}
				r.outputProgress.Add(1)
			}
		}
	}

	if output == "" {
		return nil
	}
	if fileErr != nil { // already logged
		return fileErr
	}
	r.outputProgress.Add(1)
	return writeOutputFile(output, fileBuf.Bytes())
}

// writeOutputFile replaces the content of the output file, which is created if needed. It's
// up to the system to find what the path refers to, whether it can be written to and how: it
// might be a link, in a folder shared with other users, or not even a regular file.
func writeOutputFile(path string, content []byte) error {
	file, err := os.Create(path)
	if err != nil {
		gologger.Error().Msgf("Could not create file %s: %s\n", path, err)
		return err
	}
	_, err = file.Write(content)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		gologger.Error().Msgf("Could not write file %s: %s\n", path, err)
	}
	return err
}

func ipMatchesIpVersions(ip string, ipVersions ...string) bool {
	for _, ipVersion := range ipVersions {
		if ipVersion == scan.IPv4 && iputil.IsIPv4(ip) {
			return true
		}
		if ipVersion == scan.IPv6 && iputil.IsIPv6(ip) {
			return true
		}
	}
	return false
}
