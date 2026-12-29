package result

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAddPort(t *testing.T) {
	targetIP := "127.0.0.1"
	targetPort := &port.Port{Port: 8080, Protocol: protocol.TCP}
	targetPorts := map[string]*port.Port{targetPort.String(): targetPort}

	res := NewResult()
	res.AddPort(targetIP, targetPort)

	expectedIPS := map[string]struct{}{targetIP: {}}
	assert.Equal(t, expectedIPS, res.ips)

	expectedIPSPorts := map[string]map[string]*port.Port{targetIP: targetPorts}
	assert.Equal(t, res.ipPorts, expectedIPSPorts)
}

func TestSetPorts(t *testing.T) {
	targetIP := "127.0.0.1"
	port80 := &port.Port{Port: 80, Protocol: protocol.TCP}
	port443 := &port.Port{Port: 443, Protocol: protocol.TCP}
	targetPorts := map[string]*port.Port{
		port80.String():  port80,
		port443.String(): port443,
	}

	res := NewResult()
	res.SetPorts(targetIP, []*port.Port{port80, port443})

	expectedIPS := map[string]struct{}{targetIP: {}}
	assert.Equal(t, res.ips, expectedIPS)

	expectedIPSPorts := map[string]map[string]*port.Port{targetIP: targetPorts}
	assert.Equal(t, res.ipPorts, expectedIPSPorts)
}

func TestIPHasPort(t *testing.T) {
	targetIP := "127.0.0.1"
	expectedPort := &port.Port{Port: 8080, Protocol: protocol.TCP}
	unexpectedPort := &port.Port{Port: 8081, Protocol: protocol.TCP}

	res := NewResult()
	res.AddPort(targetIP, expectedPort)
	assert.True(t, res.IPHasPort(targetIP, expectedPort))
	assert.False(t, res.IPHasPort(targetIP, unexpectedPort))
}

func TestAddIP(t *testing.T) {
	targetIP := "127.0.0.1"

	res := NewResult()
	res.AddIp(targetIP)
	expectedIPS := map[string]struct{}{targetIP: {}}
	assert.Equal(t, res.ips, expectedIPS)
}

func TestHasIP(t *testing.T) {
	targetIP := "127.0.0.1"

	res := NewResult()
	res.AddIp(targetIP)
	assert.True(t, res.HasIP(targetIP))
	assert.False(t, res.HasIP("1.2.3.4"))
}

// TestGetIPsPortsNoDeadlockWithConcurrentAddPort checks that the results can be
// iterated while ports are being added. A pending writer blocks new readers, so
// the iteration must not acquire the read lock again while holding it.
func TestGetIPsPortsNoDeadlockWithConcurrentAddPort(t *testing.T) {
	const (
		hosts      = 200
		iterations = 20
	)

	// not private, their mac address would be looked up otherwise
	hostIP := func(i int) string { return fmt.Sprintf("198.51.100.%d", i%hosts) }

	res := NewResult()
	for i := 0; i < hosts; i++ {
		res.AddPort(hostIP(i), &port.Port{Port: 80, Protocol: protocol.TCP})
	}
	res.AddSkipped(hostIP(0))

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				res.AddPort(hostIP(i), &port.Port{Port: 1000 + i%100, Protocol: protocol.TCP})
			}
		}
	}()

	deadline := time.After(5 * time.Second)
	for iteration := 0; iteration < iterations; iteration++ {
		seen := make(map[string]struct{}, hosts)
		hostResults := res.GetIPsPorts()
		for open := true; open; {
			var hostResult *HostResult
			select {
			case hostResult, open = <-hostResults:
				if open {
					seen[hostResult.IP] = struct{}{}
				}
			case <-deadline:
				require.FailNowf(t, "deadlock", "iteration %d stopped after %d hosts out of %d",
					iteration, len(seen), hosts)
			}
		}
		require.Len(t, seen, hosts, "all the hosts must be returned")
	}
}

// TestResultReplaceConcurrent checks that the results can be replaced while they
// are being read, and that readers never observe them partially replaced.
func TestResultReplaceConcurrent(t *testing.T) {
	const (
		commonIP     = "198.51.100.1"
		readers      = 4
		replacements = 500
	)
	commonPort := &port.Port{Port: 443, Protocol: protocol.TCP}
	uniquePort := &port.Port{Port: 80, Protocol: protocol.TCP}
	uniqueIP := func(i int) string { return fmt.Sprintf("203.0.113.%d", i%250) }

	// every version of the results has a host in common and one of its own
	newVersion := func(i int) *Result {
		version := NewResult()
		version.AddPort(commonIP, commonPort)
		version.AddPort(uniqueIP(i), uniquePort)
		return version
	}

	res := newVersion(0)
	res.AddSkipped(uniqueIP(0))

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if !assert.True(t, res.HasIPsPorts(), "the results were empty while being replaced") ||
					!assert.True(t, res.IPHasPort(commonIP, commonPort), "a port in common was missing while being replaced") {
					return
				}
			}
		}()
	}

	for i := 1; i <= replacements; i++ {
		res.Replace(newVersion(i))
	}
	close(stop)
	wg.Wait()

	assert.True(t, res.IPHasPort(commonIP, commonPort))
	assert.True(t, res.IPHasPort(uniqueIP(replacements), uniquePort), "the new ports must be available")
	assert.True(t, res.HasIP(uniqueIP(replacements)), "the new hosts must be available")
	assert.False(t, res.IPHasPort(uniqueIP(replacements-1), uniquePort), "the previous ports must be dropped")
	assert.False(t, res.HasIP(uniqueIP(replacements-1)), "the previous hosts must be dropped")
	assert.False(t, res.HasSkipped(uniqueIP(0)), "the previous skipped hosts must be dropped")
	assert.Equal(t, 2, res.Len())

	// still usable, the lock must not be replaced nor left locked
	res.AddPort(commonIP, uniquePort)
	assert.Equal(t, 2, res.GetPortCount(commonIP))
}
