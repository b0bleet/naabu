package runner

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/mapcidr/asn"
	"github.com/projectdiscovery/naabu/v2/pkg/privileges"
	"github.com/projectdiscovery/naabu/v2/pkg/scan"
	iputil "github.com/projectdiscovery/utils/ip"
	readerutil "github.com/projectdiscovery/utils/reader"
	"github.com/remeh/sizedwaitgroup"
)

// Load merges all the target sources into a file and pre-processes them
func (r *Runner) Load() error {
	return r.loadContext(context.Background())
}

// loadContext is like Load, but it gives up as soon as ctx is done, returning the
// reason. In stream mode streamChannel is always closed once it returns.
func (r *Runner) loadContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		r.closeStream()
		return err
	}

	r.scanner.ListenHandler.Phase.Set(scan.Init)

	// merge all target sources into a file
	targetfile, err := r.mergeToFile(ctx)
	if err != nil {
		r.closeStream()
		return err
	}
	r.targetsFile = targetfile

	// pre-process all targets (resolves all non fqdn targets to ip address)
	if err := r.preProcessTargets(ctx); err != nil {
		if ctx.Err() != nil {
			return err
		}
		gologger.Warning().Msgf("%s\n", err)
	}

	return nil
}

// closeStream signals that there are no more targets to stream, if in stream mode
func (r *Runner) closeStream() {
	if r.options.Stream && r.streamChannel != nil {
		close(r.streamChannel)
	}
}

// contextReader is a reader whose reads can be interrupted, even while blocked
type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

// Read is abandoned in background if ctx is done: the buffer must not be used
// again after an error.
func (c contextReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}

	type readResult struct {
		n   int
		err error
	}
	done := make(chan readResult, 1)
	go func() {
		n, err := c.reader.Read(p)
		done <- readResult{n: n, err: err}
	}()

	select {
	case <-c.ctx.Done():
		return 0, c.ctx.Err()
	case res := <-done:
		return res.n, res.err
	}
}

// mergeToFile merges all the targets into a temporary file and returns its name.
// The file doesn't exist anymore if an error is returned.
func (r *Runner) mergeToFile(ctx context.Context) (filename string, err error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	// merge all targets in a unique file
	tempInput, err := os.CreateTemp("", "stdin-input-*")
	if err != nil {
		return "", err
	}
	defer func() {
		if closeErr := tempInput.Close(); closeErr != nil {
			gologger.Error().Msgf("Could not close temp input: %s\n", closeErr)
		}
		if err == nil {
			return
		}
		// the caller doesn't know about the file, nobody else would remove it
		if removeErr := os.Remove(tempInput.Name()); removeErr != nil {
			gologger.Error().Msgf("Could not remove temp input: %s\n", removeErr)
		}
	}()

	// target defined via CLI argument
	if len(r.options.Host) > 0 {
		for _, v := range r.options.Host {
			_, _ = fmt.Fprintf(tempInput, "%s\n", v)
		}
	}

	// Targets from file
	if r.options.HostsFile != "" {
		f, err := os.Open(r.options.HostsFile)
		if err != nil {
			return "", err
		}
		defer func() {
			if err := f.Close(); err != nil {
				gologger.Error().Msgf("Could not close file %s: %s\n", r.options.HostsFile, err)
			}
		}()
		if _, err := io.Copy(tempInput, contextReader{ctx: ctx, reader: f}); err != nil {
			return "", err
		}
	}

	// targets from STDIN
	if r.options.Stdin {
		timeoutReader := readerutil.TimeoutReader{Reader: os.Stdin, Timeout: r.options.InputReadTimeout}
		if _, err := io.Copy(tempInput, contextReader{ctx: ctx, reader: timeoutReader}); err != nil {
			return "", err
		}
	}

	// all additional non-named cli arguments are interpreted as targets
	for _, target := range flag.Args() {
		_, _ = fmt.Fprintf(tempInput, "%s\n", target)
	}

	if err := ctx.Err(); err != nil {
		return "", err
	}

	return tempInput.Name(), nil
}

// PreProcessTargets adds all the targets of the file created by Load
func (r *Runner) PreProcessTargets() error {
	return r.preProcessTargets(context.Background())
}

// preProcessTargets is like PreProcessTargets, but it gives up as soon as ctx is
// done, returning the reason.
func (r *Runner) preProcessTargets(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	// none of the workers, which send on it, is running anymore upon return
	defer r.closeStream()

	if err := ctx.Err(); err != nil {
		return err
	}

	wg := sizedwaitgroup.New(r.options.Threads)
	f, err := os.Open(r.targetsFile)
	if err != nil {
		return err
	}
	defer func() {
		if err := f.Close(); err != nil {
			gologger.Error().Msgf("Could not close file %s: %s\n", r.targetsFile, err)
		}
	}()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if ctx.Err() != nil {
			break
		}
		if err := wg.AddWithContext(ctx); err != nil {
			break
		}
		go func(target string) {
			defer wg.Done()
			err := r.addTarget(ctx, target)
			if err == nil || ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return
			}
			gologger.Warning().Msgf("%s\n", err)
		}(s.Text())
	}

	wg.Wait()
	return ctx.Err()
}

// sendStreamTarget sends a target to the scan, unless ctx is done earlier
func (r *Runner) sendStreamTarget(ctx context.Context, target Target) error {
	// select picks randomly when more than one case is ready
	if err := ctx.Err(); err != nil {
		return err
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case r.streamChannel <- target:
		return nil
	}
}

// AddTarget adds a target to the ones to scan, resolving it if needed
func (r *Runner) AddTarget(target string) error {
	return r.addTarget(context.Background(), target)
}

// addTarget is like AddTarget, but it gives up as soon as ctx is done, returning
// the reason.
func (r *Runner) addTarget(ctx context.Context, target string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	target = strings.TrimSpace(target)
	if target == "" {
		return nil
	}
	if asn.IsASN(target) {
		// Get CIDRs for ASN
		cidrs, err := asn.GetCIDRsForASNNum(target)
		if err != nil {
			return err
		}
		for _, cidr := range cidrs {
			if err := ctx.Err(); err != nil {
				return err
			}
			if r.options.Stream {
				if err := r.sendStreamTarget(ctx, Target{Cidr: cidr.String()}); err != nil {
					return err
				}
			} else if err := r.scanner.IPRanger.AddHostWithMetadata(cidr.String(), "cidr"); err != nil { // Add cidr directly to ranger, as single ips would allocate more resources later
				gologger.Warning().Msgf("%s\n", err)
			}
		}
		return nil
	}
	if iputil.IsCIDR(target) {
		if r.options.Stream {
			if err := r.sendStreamTarget(ctx, Target{Cidr: target}); err != nil {
				return err
			}
		} else if err := r.scanner.IPRanger.AddHostWithMetadata(target, "cidr"); err != nil { // Add cidr directly to ranger, as single ips would allocate more resources later
			gologger.Warning().Msgf("%s\n", err)
		}
		return nil
	}
	if iputil.IsIP(target) && !r.scanner.IPRanger.Contains(target) {
		ip := net.ParseIP(target)
		// convert ip4 expressed as ip6 back to ip4
		if ip.To4() != nil {
			target = ip.To4().String()
		}
		if r.options.Stream {
			if err := r.sendStreamTarget(ctx, Target{Cidr: iputil.ToCidr(target).String()}); err != nil {
				return err
			}
		} else {
			metadata := "ip"
			if r.options.ReversePTR {
				names, err := iputil.ToFQDN(target)
				if err != nil {
					gologger.Debug().Msgf("reverse ptr failed for %s: %s\n", target, err)
				} else {
					metadata = strings.Trim(names[0], ".")
				}
			}
			err := r.scanner.IPRanger.AddHostWithMetadata(target, metadata)
			if err != nil {
				gologger.Warning().Msgf("%s\n", err)
			}
		}
		return nil
	}

	host, port, hasPort := getPort(target)

	targetToResolve := target
	if hasPort {
		targetToResolve = host
	}
	ips, err := r.resolveFQDN(targetToResolve)
	if err != nil {
		return err
	}

	for _, ip := range ips {
		if err := ctx.Err(); err != nil {
			return err
		}
		if r.options.Stream {
			if hasPort {
				if err := r.sendStreamTarget(ctx, Target{Ip: ip, Port: port}); err != nil {
					return err
				}
				if len(r.options.Ports) > 0 {
					if err := r.sendStreamTarget(ctx, Target{Cidr: iputil.ToCidr(ip).String()}); err != nil {
						return err
					}
					if err := r.scanner.IPRanger.AddHostWithMetadata(joinHostPort(ip, ""), target); err != nil {
						gologger.Warning().Msgf("%s\n", err)
					}
				}
			} else {
				if err := r.sendStreamTarget(ctx, Target{Cidr: iputil.ToCidr(ip).String()}); err != nil {
					return err
				}
				if err := r.scanner.IPRanger.AddHostWithMetadata(joinHostPort(ip, port), target); err != nil {
					gologger.Warning().Msgf("%s\n", err)
				}
			}
		} else if hasPort {
			if len(r.options.Ports) > 0 {
				if err := r.scanner.IPRanger.AddHostWithMetadata(joinHostPort(ip, ""), target); err != nil {
					gologger.Warning().Msgf("%s\n", err)
				}
			} else {
				if err := r.scanner.IPRanger.AddHostWithMetadata(joinHostPort(ip, port), target); err != nil {
					gologger.Warning().Msgf("%s\n", err)
				}
			}
		} else if err := r.scanner.IPRanger.AddHostWithMetadata(ip, target); err != nil {
			gologger.Warning().Msgf("%s\n", err)
		}
	}

	return nil
}

func joinHostPort(host, port string) string {
	if port == "" {
		return host
	}

	return net.JoinHostPort(host, port)
}

func (r *Runner) resolveFQDN(target string) ([]string, error) {
	ipsV4, ipsV6, err := r.host2ips(target)
	if err != nil {
		return nil, err
	}

	var (
		initialHosts   []string
		initialHostsV6 []string
		hostIPS        []string
	)
	for _, ip := range ipsV4 {
		if !r.scanner.IPRanger.Np.ValidateAddress(ip) {
			gologger.Warning().Msgf("Skipping host %s as ip %s was excluded\n", target, ip)
			continue
		}

		initialHosts = append(initialHosts, ip)
	}
	for _, ip := range ipsV6 {
		if !r.scanner.IPRanger.Np.ValidateAddress(ip) {
			gologger.Warning().Msgf("Skipping host %s as ip %s was excluded\n", target, ip)
			continue
		}

		initialHostsV6 = append(initialHostsV6, ip)
	}
	if len(initialHosts) == 0 && len(initialHostsV6) == 0 {
		return []string{}, nil
	}

	// If the user has specified ping probes, perform ping on addresses
	if privileges.IsPrivileged && r.options.Ping && len(initialHosts) > 1 {
		// Scan the hosts found for ping probes
		pingResults, err := scan.PingHosts(initialHosts)
		if err != nil {
			gologger.Warning().Msgf("Could not perform ping scan on %s: %s\n", target, err)
			return []string{}, err
		}
		for _, result := range pingResults.Hosts {
			if result.Type == scan.HostActive {
				gologger.Debug().Msgf("Ping probe succeed for %s: latency=%s\n", result.Host, result.Latency)
			} else {
				gologger.Debug().Msgf("Ping probe failed for %s: error=%s\n", result.Host, result.Error)
			}
		}

		// Get the fastest host in the list of hosts
		fastestHost, err := pingResults.GetFastestHost()
		if err != nil {
			gologger.Warning().Msgf("No active host found for %s: %s\n", target, err)
			return []string{}, err
		}
		gologger.Info().Msgf("Fastest host found for target: %s (%s)\n", fastestHost.Host, fastestHost.Latency)
		hostIPS = append(hostIPS, fastestHost.Host)
	} else if r.options.ScanAllIPS {
		hostIPS = append(initialHosts, initialHostsV6...)
	} else {
		if len(initialHosts) > 0 {
			hostIPS = append(hostIPS, initialHosts[0])
		}
		if len(initialHostsV6) > 0 {
			hostIPS = append(hostIPS, initialHostsV6[0])
		}
	}

	for _, hostIP := range hostIPS {
		if r.scanner.IPRanger.Contains(hostIP) {
			gologger.Debug().Msgf("Using ip %s for host %s enumeration\n", hostIP, target)
		}
	}

	return hostIPS, nil
}
