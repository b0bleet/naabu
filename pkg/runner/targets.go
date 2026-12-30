package runner

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/mapcidr/asn"
	"github.com/projectdiscovery/naabu/v2/pkg/privileges"
	"github.com/projectdiscovery/naabu/v2/pkg/scan"
	iputil "github.com/projectdiscovery/utils/ip"
	readerutil "github.com/projectdiscovery/utils/reader"
	"github.com/remeh/sizedwaitgroup"
)

// inputBufferSize is the size of the chunks in which the targets are read
const inputBufferSize = 32 * 1024

// errStreamClosed is returned when there are targets to stream, but the stream was
// already closed, as it happens once all the targets, or none of them, are loaded.
var errStreamClosed = fmt.Errorf("the stream of targets is already closed: %w", io.ErrClosedPipe)

// errPollUnsupported is returned when there is no way to wait for a file to be ready,
// e.g. poll doesn't support terminals on some systems. Nothing was read from it.
var errPollUnsupported = errors.New("the file can't be polled")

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
	// none of the targets could be streamed, they must not be silently ignored
	if r.options.Stream && r.streamClosed.Load() {
		return errStreamClosed
	}

	r.scanner.ListenHandler.Phase.Set(scan.Init)

	// merge all target sources into a file
	targetfile, err := r.mergeToFile(ctx)
	if err != nil {
		r.closeStream()
		return err
	}
	r.setTargetsFile(targetfile)
	// nobody needs it once it's processed
	defer func() {
		if err := r.CleanupTargetsFile(); err != nil {
			gologger.Error().Msgf("Could not remove temp input: %s\n", err)
		}
	}()

	// pre-process all targets (resolves all non fqdn targets to ip address)
	return r.preProcessTargets(ctx)
}

func (r *Runner) setTargetsFile(path string) {
	r.targetsFileMu.Lock()
	defer r.targetsFileMu.Unlock()

	r.targetsFile = path
}

func (r *Runner) getTargetsFile() string {
	r.targetsFileMu.Lock()
	defer r.targetsFileMu.Unlock()

	return r.targetsFile
}

// CleanupTargetsFile removes the temporary file with the merged targets, if any. It can
// be called at any time, even while the targets are being loaded, and more than once.
func (r *Runner) CleanupTargetsFile() error {
	r.targetsFileMu.Lock()
	path := r.targetsFile
	r.targetsFile = ""
	r.targetsFileMu.Unlock()

	if path == "" {
		return nil
	}
	return os.RemoveAll(path)
}

// closeStream signals that there are no more targets to stream, if in stream mode.
// It can be called more than once.
func (r *Runner) closeStream() {
	if r.options.Stream && r.streamChannel != nil {
		r.closeStreamOnce.Do(func() {
			r.streamClosed.Store(true)
			close(r.streamChannel)
		})
	}
}

// openFileContext opens a file for reading. Opening a named pipe blocks until there
// is also a writer: it gives up as soon as ctx is done, returning the reason.
func openFileContext(ctx context.Context, path string) (*os.File, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeNamedPipe == 0 {
		return os.Open(path)
	}
	return openNamedPipe(ctx, path)
}

// copyHostsFile copies the file with the targets to dst, until ctx is done
func copyHostsFile(ctx context.Context, dst io.Writer, src *os.File) error {
	info, err := src.Stat()
	if err != nil {
		return err
	}
	// only these might wait for somebody to write, for as long as it takes
	if info.Mode()&(os.ModeNamedPipe|os.ModeCharDevice) != 0 {
		return copyBlockingInput(ctx, dst, src, 0)
	}
	return copyInput(ctx, dst, src)
}

// copyInput copies src to dst until EOF in the calling goroutine. It gives up if ctx
// is done, returning the reason, but it can't interrupt a read that is blocked.
func copyInput(ctx context.Context, dst io.Writer, src io.Reader) error {
	buf := make([]byte, inputBufferSize)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, readErr := src.Read(buf)
		if err := ctx.Err(); err != nil {
			return err
		}
		if n > 0 {
			if _, err := dst.Write(buf[:n]); err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}

// copyBlockingInput is like copyInput, but it's also able to interrupt a read that is
// blocked: as soon as ctx is done, or with readerutil.ErrTimeout if nothing is read
// for idleTimeout, unless it's not positive.
func copyBlockingInput(ctx context.Context, dst io.Writer, src io.Reader, idleTimeout time.Duration) error {
	// not all the files support deadlines, it depends on what they refer to
	if d, ok := src.(deadlineReader); ok && d.SetReadDeadline(time.Time{}) == nil {
		return copyDeadlineInput(ctx, dst, d, idleTimeout)
	}
	if handled, err := copyPlatformBlockingInput(ctx, dst, src, idleTimeout); handled {
		return err
	}
	return copyBackgroundInput(ctx, dst, src, idleTimeout)
}

// deadlineReader is a reader whose reads can be interrupted
type deadlineReader interface {
	io.Reader
	SetReadDeadline(t time.Time) error
}

// idleTimeoutReader is a reader whose reads fail with readerutil.ErrTimeout if they
// take longer than timeout, unless it's not positive.
type idleTimeoutReader struct {
	ctx     context.Context
	src     deadlineReader
	timeout time.Duration
}

func (r idleTimeoutReader) Read(p []byte) (int, error) {
	if r.timeout > 0 {
		if err := r.src.SetReadDeadline(time.Now().Add(r.timeout)); err != nil {
			return 0, err
		}
		// It might have just replaced the deadline set upon cancellation. If it's
		// cancelled after this check instead, that one is the last to be set.
		if err := r.ctx.Err(); err != nil {
			return 0, err
		}
	}

	n, err := r.src.Read(p)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		err = readerutil.ErrTimeout
	}
	return n, err
}

// copyDeadlineInput is copyBlockingInput for readers that support deadlines. Nothing
// is left running once it returns, thus src can be safely used by somebody else.
func copyDeadlineInput(ctx context.Context, dst io.Writer, src deadlineReader, idleTimeout time.Duration) error {
	finished, watcherDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watcherDone)

		select {
		case <-ctx.Done():
			// interrupts the read in progress and prevents further ones
			_ = src.SetReadDeadline(time.Now())
		case <-finished:
		}
	}()
	defer func() {
		close(finished)
		<-watcherDone
		_ = src.SetReadDeadline(time.Time{})
	}()

	return copyInput(ctx, dst, idleTimeoutReader{ctx: ctx, src: src, timeout: idleTimeout})
}

// copyBackgroundInput is copyBlockingInput for any other reader. There is no way to
// interrupt a read in progress: if it gives up, that one is abandoned in background
// and what it returns, if ever, is lost. No further reads are performed.
func copyBackgroundInput(ctx context.Context, dst io.Writer, src io.Reader, idleTimeout time.Duration) error {
	type chunk struct {
		data []byte
		err  error
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	chunks := make(chan chunk)
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		// never shared, the read using it might outlive this call
		buf := make([]byte, inputBufferSize)
		for {
			n, err := src.Read(buf)
			select {
			case chunks <- chunk{data: bytes.Clone(buf[:n]), err: err}:
			case <-finished:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	var (
		timer *time.Timer
		idle  <-chan time.Time // blocks forever without a timeout
	)
	if idleTimeout > 0 {
		timer = time.NewTimer(idleTimeout)
		defer timer.Stop()
		idle = timer.C
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-idle:
			return readerutil.ErrTimeout
		case c := <-chunks:
			if err := ctx.Err(); err != nil {
				return err
			}
			if len(c.data) > 0 {
				if _, err := dst.Write(c.data); err != nil {
					return err
				}
			}
			if c.err == io.EOF {
				return nil
			}
			if c.err != nil {
				return c.err
			}
			if timer != nil {
				timer.Reset(idleTimeout)
			}
		}
	}
}

// mergeToFile merges all the targets into a temporary file and returns its name.
// The file doesn't exist anymore if an error is returned.
func (r *Runner) mergeToFile(ctx context.Context) (filename string, err error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	// Opened before creating the temporary file, as it might fail or block for as long
	// as there is nobody writing to it
	var hostsFile *os.File
	if r.options.HostsFile != "" {
		hostsFile, err = openFileContext(ctx, r.options.HostsFile)
		if err != nil {
			return "", err
		}
		defer func() {
			if err := hostsFile.Close(); err != nil {
				gologger.Error().Msgf("Could not close file %s: %s\n", r.options.HostsFile, err)
			}
		}()
	}

	// merge all targets in a unique file
	tempInput, err := os.CreateTemp("", "stdin-input-*")
	if err != nil {
		return "", err
	}
	// Reading the targets might take forever. If the process is forced to exit earlier,
	// it's up to who does it to call CleanupTargetsFile.
	r.setTargetsFile(tempInput.Name())
	defer func() {
		if closeErr := tempInput.Close(); closeErr != nil {
			gologger.Error().Msgf("Could not close temp input: %s\n", closeErr)
		}
		if err == nil {
			return
		}
		// the caller doesn't know about the file, unless it was already removed
		if removeErr := os.Remove(tempInput.Name()); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			gologger.Error().Msgf("Could not remove temp input: %s\n", removeErr)
		}
		r.setTargetsFile("")
	}()

	// target defined via CLI argument
	if len(r.options.Host) > 0 {
		for _, v := range r.options.Host {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			_, _ = fmt.Fprintf(tempInput, "%s\n", v)
		}
	}

	// Targets from file
	if hostsFile != nil {
		if err := copyHostsFile(ctx, tempInput, hostsFile); err != nil {
			return "", err
		}
	}

	// targets from STDIN
	if r.options.Stdin {
		var stdin io.Reader = os.Stdin
		if r.stdin != nil {
			stdin = r.stdin
		}
		if err := copyBlockingInput(ctx, tempInput, stdin, r.options.InputReadTimeout); err != nil {
			return "", err
		}
	}

	// all additional non-named cli arguments are interpreted as targets
	for _, target := range flag.Args() {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		_, _ = fmt.Fprintf(tempInput, "%s\n", target)
	}

	if err := ctx.Err(); err != nil {
		return "", err
	}

	return tempInput.Name(), nil
}

// PreProcessTargets adds all the targets of the file with the merged ones. There is no
// need to call it after Load, which already does it and then removes the file.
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
	if r.options.Stream && r.streamClosed.Load() {
		return errStreamClosed
	}

	wg := sizedwaitgroup.New(r.options.Threads)
	targetsFile := r.getTargetsFile()
	f, err := os.Open(targetsFile)
	if err != nil {
		return err
	}
	defer func() {
		if err := f.Close(); err != nil {
			gologger.Error().Msgf("Could not close file %s: %s\n", targetsFile, err)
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

	if err := ctx.Err(); err != nil {
		return err
	}
	// the targets left, e.g. the ones after a line that is too long, were not read
	return s.Err()
}

// sendStreamTarget sends a target to the scan, unless ctx is done earlier or the
// stream was already closed.
func (r *Runner) sendStreamTarget(ctx context.Context, target Target) error {
	// select picks randomly when more than one case is ready
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.streamClosed.Load() {
		return errStreamClosed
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
