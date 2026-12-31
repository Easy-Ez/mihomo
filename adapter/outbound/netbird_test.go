//go:build with_gvisor && !no_netbird

package outbound

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"

	"github.com/sagernet/sing-netbird"
	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing/common/buf"
	singM "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

func decodeNetBirdOption(t *testing.T, mapping map[string]any) NetBirdOption {
	t.Helper()
	var option NetBirdOption
	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	require.NoError(t, decoder.Decode(mapping, &option))
	return option
}

func TestNetBirdClientOptions(t *testing.T) {
	psk := make([]byte, 32)
	psk[0] = 1
	options, err := decodeNetBirdOption(t, map[string]any{
		"name":                   "nb",
		"management-url":         "https://netbird.example.com:8443",
		"hostname":               "laptop",
		"setup-key":              "key",
		"exit-node":              "exit",
		"pre-shared-key":         base64.StdEncoding.EncodeToString(psk),
		"post-quantum":           "required",
		"mtu":                    1300,
		"report-serial":          "SERIAL",
		"report-mac":             "02-00-00-00-00-AB",
		"report-model":           "Model1,1",
		"report-manufacturer":    "Vendor",
		"report-os":              "linux",
		"report-arch":            "arm64",
		"report-os-version":      "24.10",
		"report-kernel-version":  "6.8.0",
		"client-app-name":        "app",
		"client-app-version":     "1.2",
		"client-netbird-version": "0.90.0",
	}).clientOptions()
	require.NoError(t, err)
	require.Equal(t, netbird.Options{
		Hostname:       "laptop",
		ManagementURL:  "https://netbird.example.com:8443",
		SetupKey:       "key",
		ExitNode:       "exit",
		PreSharedKey:   psk,
		PQMode:         control.PQModeStrict,
		MTU:            1300,
		SerialNumber:   "SERIAL",
		ReportMAC:      "02:00:00:00:00:ab",
		ProductName:    "Model1,1",
		Manufacturer:   "Vendor",
		GoOS:           "linux",
		Platform:       "arm64",
		OSVersion:      "24.10",
		KernelVersion:  "6.8.0",
		AppName:        "app",
		AppVersion:     "1.2",
		NetbirdVersion: "0.90.0",
	}, options)
}

func TestNetBirdClientOptionsDefaults(t *testing.T) {
	options, err := NetBirdOption{ManagementURL: "https://netbird.example.com"}.clientOptions()
	require.NoError(t, err)
	require.Equal(t, C.MihomoName, options.AppName)
	require.Equal(t, C.Version, options.AppVersion)
	require.EqualValues(t, netbird.DefaultMTU, options.MTU)
	// Empty means that the library reports the real values of this machine.
	require.Empty(t, options.SerialNumber)
	require.Empty(t, options.ReportMAC)
	require.Empty(t, options.GoOS)
	require.Empty(t, options.OSVersion)
	require.Empty(t, options.NetbirdVersion)

	// The version of mihomo must not be attributed to another application.
	options, err = NetBirdOption{ManagementURL: "https://netbird.example.com", ClientAppName: "app"}.clientOptions()
	require.NoError(t, err)
	require.Empty(t, options.AppVersion)
}

func TestNetBirdRejectsInvalidOptions(t *testing.T) {
	for name, change := range map[string]func(*NetBirdOption){
		"no management url":     func(o *NetBirdOption) { o.ManagementURL = "" },
		"management url scheme": func(o *NetBirdOption) { o.ManagementURL = "netbird.example.com:8443" },
		"os":                    func(o *NetBirdOption) { o.ReportOS = "macOS" },
		"mac":                   func(o *NetBirdOption) { o.ReportMAC = "nope" },
		"pre-shared key":        func(o *NetBirdOption) { o.PreSharedKey = "c2hvcnQ=" },
		"post quantum":          func(o *NetBirdOption) { o.PostQuantum = "yes" },
		"mtu":                   func(o *NetBirdOption) { o.MTU = netbird.MaxMTU + 1 },
		"username only":         func(o *NetBirdOption) { o.Username = "user" },
		"password only":         func(o *NetBirdOption) { o.Password = "secret" },
		"totp secret only":      func(o *NetBirdOption) { o.TOTPSecret = "JBSWY3DPEHPK3PXP" },
		"unsafe state dir":      func(o *NetBirdOption) { o.StateDir = "/netbird-outside-home" },
	} {
		t.Run(name, func(t *testing.T) {
			option := NetBirdOption{Name: "nb", ManagementURL: "https://netbird.example.com"}
			change(&option)
			_, err := NewNetBird(option)
			require.Error(t, err)
		})
	}
}

// Creating an outbound happens for every configuration check, so it must not
// touch the state directory or the network.
func TestNetBirdStartsLazily(t *testing.T) {
	home := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	defer C.SetHomeDir(home)
	outbound, err := NewNetBird(NetBirdOption{Name: "nb", ManagementURL: "https://netbird.example.com"})
	require.NoError(t, err)
	require.NoDirExists(t, outbound.option.StateDir)
	require.NoError(t, outbound.Close())
	_, err = outbound.DialContext(context.Background(), &C.Metadata{Host: "example.com", DstPort: 443})
	require.ErrorIs(t, err, net.ErrClosed)
	require.NoDirExists(t, outbound.option.StateDir)
}

// The configured CA certificates are only applied after all proxies were created.
func TestNetBirdLoginTrustsCertificatesAddedLater(t *testing.T) {
	var visited atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		visited.Store(true)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(ca.ResetCertificate)
	ca.ResetCertificate()

	outbound, err := NewNetBird(NetBirdOption{
		Name:          "nb",
		ManagementURL: server.URL,
		Username:      "user",
		Password:      "password",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = outbound.Close() })

	ca.ResetCertificate()
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	require.NoError(t, ca.AddCertificate(string(certificate)))

	// The empty page ends the login, but only after the certificate was accepted.
	err = outbound.login.Login(context.Background(), server.URL+"/?redirect_uri="+url.QueryEscape("http://localhost:53000/"))
	require.ErrorContains(t, err, "unexpected login page")
	require.True(t, visited.Load())
}

func TestNetBirdStateDirectoryHasOneOwner(t *testing.T) {
	registry := netBirdRegistry{owners: make(map[string]*NetBird)}
	newOutbound := func(directory string) *NetBird {
		n := &NetBird{Base: NewBase(BaseOption{Name: "nb"}), option: NetBirdOption{StateDir: directory}}
		n.ctx, n.cancel = context.WithCancel(context.Background())
		return n
	}
	old, other, next := newOutbound("a"), newOutbound("b"), newOutbound("a")
	registry.claim(old)
	registry.claim(other)
	registry.claim(next)
	require.Error(t, old.ctx.Err())
	require.NoError(t, other.ctx.Err())
	require.NoError(t, next.ctx.Err())
	registry.release(old) // Must not take the directory away from its new owner.
	require.Same(t, next, registry.owners["a"])
}

// netBirdBridgePair connects two bridges as if a tunnel was between them.
func netBirdBridgePair(t *testing.T, mode string) (client, server *netBirdBridge, received *atomic.Int64) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	option := IPStackOption{Mode: mode}
	option.normalize()
	require.NoError(t, option.validate())
	received = new(atomic.Int64)
	deliver := func(to **netBirdBridge) func([][]byte) {
		return func(packets [][]byte) {
			buffers := make([]*buf.Buffer, 0, len(packets))
			for _, packet := range packets {
				received.Add(1)
				buffer := buf.NewSize(len(packet))
				_, _ = buffer.Write(packet)
				buffers = append(buffers, buffer)
			}
			_ = (*to).writeInbound(buffers)
		}
	}
	client = newNetBirdBridge(ctx, "client", deliver(&server), option, netbird.DefaultMTU)
	server = newNetBirdBridge(ctx, "server", deliver(&client), option, netbird.DefaultMTU)
	t.Cleanup(func() {
		cancel()
		client.close()
		server.close()
	})
	return client, server, received
}

func netBirdConfig(addresses ...string) netbird.InterfaceConfig {
	var config netbird.InterfaceConfig
	for _, address := range addresses {
		config.Addresses = append(config.Addresses, netip.MustParsePrefix(address))
	}
	return config
}

func TestNetBirdBridgeCarriesTraffic(t *testing.T) {
	for _, mode := range []string{"gvisor", "mips"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			client, server, _ := netBirdBridgePair(t, mode)
			require.NoError(t, client.configure(netBirdConfig("100.64.0.1/10")))
			require.NoError(t, server.configure(netBirdConfig("100.64.0.2/10")))

			serverConn, err := server.stack().ListenUDP(ctx, "udp", netip.MustParseAddrPort("100.64.0.2:5353"))
			require.NoError(t, err)
			defer serverConn.Close()
			go func() {
				buffer := make([]byte, 2048)
				for {
					n, from, err := serverConn.ReadFrom(buffer)
					if err != nil {
						return
					}
					_, _ = serverConn.WriteTo(buffer[:n], from)
				}
			}()

			clientConn, err := netBirdOverlayDialer{client}.DialContext(ctx, "udp", singM.ParseSocksaddrHostPort("100.64.0.2", 5353))
			require.NoError(t, err)
			defer clientConn.Close()
			require.NoError(t, clientConn.SetDeadline(time.Now().Add(10*time.Second)))
			payload := make([]byte, 1200) // Must fit the MTU without fragments.
			copy(payload, "hello")
			_, err = clientConn.Write(payload)
			require.NoError(t, err)
			reply := make([]byte, len(payload))
			_, err = io.ReadFull(clientConn, reply)
			require.NoError(t, err)
			require.Equal(t, payload, reply)
		})
	}
}

func TestNetBirdBridgeFollowsAddressChanges(t *testing.T) {
	client, _, received := netBirdBridgePair(t, "gvisor")
	_, err := netBirdOverlayDialer{client}.DialContext(context.Background(), "udp", singM.ParseSocksaddrHostPort("100.64.0.2", 53))
	require.ErrorIs(t, err, netbird.ErrNotReady)

	require.NoError(t, client.configure(netBirdConfig()))
	require.Nil(t, client.stack())
	require.NoError(t, client.configure(netBirdConfig("100.64.0.1/10", "fd00::1/64")))
	first := client.stack()
	require.NotNil(t, first)

	// Routes change far more often than addresses and must not break connections.
	config := netBirdConfig("100.64.0.1/10", "fd00::1/64")
	config.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	require.NoError(t, client.configure(config))
	require.Same(t, first, client.stack())

	require.NoError(t, client.configure(netBirdConfig("100.64.0.9/10")))
	second := client.stack()
	require.NotSame(t, first, second)
	conn, err := netBirdOverlayDialer{client}.DialContext(context.Background(), "udp", singM.ParseSocksaddrHostPort("100.64.0.2", 53))
	require.NoError(t, err)
	defer conn.Close()
	before := received.Load()
	_, err = conn.Write([]byte("x"))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return received.Load() > before }, 5*time.Second, 5*time.Millisecond)

	require.NoError(t, client.configure(netBirdConfig()))
	require.Nil(t, client.stack())
}
