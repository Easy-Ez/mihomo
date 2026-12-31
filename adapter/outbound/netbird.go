//go:build with_gvisor && !no_netbird

package outbound

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/ntp"
	"github.com/metacubex/mihomo/transport/netbird/login"

	D "github.com/miekg/dns"
	"github.com/sagernet/sing-netbird"
	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/key"
)

const (
	// netBirdSettleTime is how long after joining the network a missing route may
	// still appear. Management can assign groups, and with them the exit node, late.
	netBirdSettleTime = time.Minute

	netBirdLoginMinBackoff = 5 * time.Second
	netBirdLoginMaxBackoff = 5 * time.Minute
	// netBirdLoginMaxAttempts bounds logins that succeed without getting the device registered.
	netBirdLoginMaxAttempts = 3
)

type NetBird struct {
	*Base
	option   NetBirdOption
	login    *login.Client
	resolver resolver.Resolver

	ctx    context.Context
	cancel context.CancelFunc

	access sync.Mutex
	client *netbird.Client
	bridge *netBirdBridge

	loginFailed chan struct{} // closed after loginErr is set
	loginErr    error
}

type NetBirdOption struct {
	BasicOption
	Name          string `proxy:"name"`
	ManagementURL string `proxy:"management-url"`
	Hostname      string `proxy:"hostname,omitempty"`
	StateDir      string `proxy:"state-dir,omitempty"`

	SetupKey   string `proxy:"setup-key,omitempty"`
	Username   string `proxy:"username,omitempty"`
	Password   string `proxy:"password,omitempty"`
	TOTPSecret string `proxy:"totp-secret,omitempty"`

	ExitNode     string `proxy:"exit-node,omitempty"`
	PreSharedKey string `proxy:"pre-shared-key,omitempty"`
	PostQuantum  string `proxy:"post-quantum,omitempty"`
	MTU          int    `proxy:"mtu,omitempty"`

	IPStack IPStackOption `proxy:"ip-stack,omitempty"`

	RemoteDnsResolve bool     `proxy:"remote-dns-resolve,omitempty"`
	Dns              []string `proxy:"dns,omitempty"`

	ReportSerial       string `proxy:"report-serial,omitempty"`
	ReportMAC          string `proxy:"report-mac,omitempty"`
	ReportModel        string `proxy:"report-model,omitempty"`
	ReportManufacturer string `proxy:"report-manufacturer,omitempty"`

	ReportOS            string `proxy:"report-os,omitempty"`
	ReportArch          string `proxy:"report-arch,omitempty"`
	ReportOSVersion     string `proxy:"report-os-version,omitempty"`
	ReportKernelVersion string `proxy:"report-kernel-version,omitempty"`

	ClientAppName        string `proxy:"client-app-name,omitempty"`
	ClientAppVersion     string `proxy:"client-app-version,omitempty"`
	ClientNetbirdVersion string `proxy:"client-netbird-version,omitempty"`
}

// clientOptions validates the option and maps it to the options of the NetBird client.
func (o NetBirdOption) clientOptions() (options netbird.Options, err error) {
	managementURL, err := url.Parse(o.ManagementURL)
	if err != nil || managementURL.Scheme != "https" && managementURL.Scheme != "http" || managementURL.Hostname() == "" {
		return options, errors.New("netbird management-url must be a http(s) URL")
	}
	options = netbird.Options{
		Hostname:       o.Hostname,
		StateDirectory: o.StateDir,
		ManagementURL:  netbird.NormalizeManagementURL(o.ManagementURL),
		SetupKey:       o.SetupKey,
		ExitNode:       o.ExitNode,

		SerialNumber: o.ReportSerial,
		ProductName:  o.ReportModel,
		Manufacturer: o.ReportManufacturer,

		GoOS:          o.ReportOS,
		Platform:      o.ReportArch,
		OSVersion:     o.ReportOSVersion,
		KernelVersion: o.ReportKernelVersion,

		AppName:        o.ClientAppName,
		AppVersion:     o.ClientAppVersion,
		NetbirdVersion: o.ClientNetbirdVersion,
	}
	if options.AppName == "" {
		options.AppName = C.MihomoName
		if options.AppVersion == "" {
			options.AppVersion = C.Version
		}
	}
	switch o.ReportOS {
	case "", "darwin", "linux", "windows", "android", "ios", "freebsd":
	default:
		return options, fmt.Errorf("invalid netbird report-os %q; expected darwin, linux, windows, android, ios or freebsd", o.ReportOS)
	}
	if o.ReportMAC != "" {
		mac, err := net.ParseMAC(o.ReportMAC)
		if err != nil {
			return options, fmt.Errorf("invalid netbird report-mac: %w", err)
		}
		options.ReportMAC = mac.String()
	}
	if o.PreSharedKey != "" {
		options.PreSharedKey, err = base64.StdEncoding.DecodeString(o.PreSharedKey)
		if err != nil || len(options.PreSharedKey) != key.Size {
			return options, fmt.Errorf("netbird pre-shared-key must be %d bytes in base64", key.Size)
		}
	}
	switch o.PostQuantum {
	case "":
		options.PQMode = control.PQModeOff
	case "preferred":
		options.PQMode = control.PQModePermissive
	case "required":
		options.PQMode = control.PQModeStrict
	default:
		return options, fmt.Errorf("invalid netbird post-quantum %q; expected preferred or required", o.PostQuantum)
	}
	if o.MTU < 0 || o.MTU > netbird.MaxMTU {
		return options, fmt.Errorf("invalid netbird mtu: %d", o.MTU)
	}
	options.MTU = uint16(o.MTU)
	if options.MTU == 0 {
		options.MTU = netbird.DefaultMTU
	}
	return options, nil
}

func NewNetBird(option NetBirdOption) (*NetBird, error) {
	option.IPStack.normalize()
	if err := option.IPStack.validate(); err != nil {
		return nil, err
	}
	if option.StateDir == "" {
		option.StateDir = "netbird"
	}
	option.StateDir = C.Path.Resolve(option.StateDir)
	if !C.Path.IsSafePath(option.StateDir) {
		return nil, C.Path.ErrNotSafePath(option.StateDir)
	}
	options, err := option.clientOptions()
	if err != nil {
		return nil, err
	}

	outbound := &NetBird{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         options.ManagementURL,
			Type:         C.NetBird,
			ProviderName: option.ProviderName,
			UDP:          true,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option:      option,
		loginFailed: make(chan struct{}),
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())

	if option.Username != "" || option.Password != "" || option.TOTPSecret != "" {
		managementURL, _ := url.Parse(options.ManagementURL)
		outbound.login, err = login.NewClient(login.Options{
			Username:    option.Username,
			Password:    option.Password,
			TOTPSecret:  option.TOTPSecret,
			TrustedHost: managementURL.Hostname(),
			DialContext: outbound.dialer.DialContext,
			TLSConfig:   netBirdTLSConfig(),
		})
		if err != nil {
			return nil, fmt.Errorf("invalid netbird login: %w", err)
		}
	}
	if option.RemoteDnsResolve {
		if len(option.Dns) > 0 {
			nss, err := dns.ParseNameServer(option.Dns)
			if err != nil {
				return nil, err
			}
			for i := range nss {
				nss[i].ProxyAdapter = outbound
			}
			outbound.resolver = dns.NewResolver(dns.Config{Main: nss, IPv6: true})
		} else {
			outbound.resolver = dns.NewResolverFromClient(netBirdDNSClient{outbound})
		}
	}
	outbound.ctx, outbound.cancel = context.WithCancel(context.Background())
	return outbound, nil
}

func netBirdTLSConfig() *tls.Config {
	return &tls.Config{RootCAs: ca.GetCertPool(), Time: ntp.Now}
}

func (n *NetBird) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	if _, _, err = n.ready(ctx, netip.Addr{}); err != nil {
		return nil, err
	}
	r := n.resolver
	if r == nil {
		r = resolver.DefaultResolver
	}
	options := n.DialOptions()
	options = append(options, dialer.WithResolver(r))
	options = append(options, dialer.WithNetDialer(dialer.NetDialerFunc(n.dialOverlay)))
	address := metadata.RemoteAddress()
	if n.resolver == nil && metadata.Resolved() {
		address = metadata.AddrPort().String()
	}
	conn, err := dialer.NewDialer(options...).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, errors.New("conn is nil")
	}
	return NewConn(conn, n), nil
}

// dialOverlay dials an IP address once the network has a route to it.
func (n *NetBird) dialOverlay(ctx context.Context, network, address string) (net.Conn, error) {
	destination, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	_, stack, err := n.ready(ctx, destination.Addr().Unmap())
	if err != nil {
		return nil, err
	}
	return ipStackNetDialer{stack: stack}.DialContext(ctx, network, address)
}

func (n *NetBird) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if err = n.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	_, stack, err := n.ready(ctx, metadata.DstIP.Unmap())
	if err != nil {
		return nil, err
	}
	// The ipStack contract guarantees that a generic UDP wildcard supports both address families.
	pc, err := stack.ListenUDP(ctx, "udp", netip.AddrPort{})
	if err != nil {
		return nil, err
	}
	if pc == nil {
		return nil, errors.New("packetConn is nil")
	}
	return NewPacketConn(pc, n), nil
}

func (n *NetBird) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	if (!metadata.Resolved() || n.resolver != nil) && metadata.Host != "" {
		r := n.resolver
		if r == nil {
			r = resolver.DefaultResolver
		}
		ip, err := resolveIPWithResolver(ctx, metadata.Host, n.prefer, r)
		if err != nil {
			return fmt.Errorf("can't resolve ip: %w", err)
		}
		metadata.DstIP = ip
	}
	return nil
}

func (n *NetBird) ProxyInfo() C.ProxyInfo {
	info := n.Base.ProxyInfo()
	info.DialerProxy = n.option.DialerProxy
	return info
}

func (n *NetBird) IsL3Protocol(metadata *C.Metadata) bool {
	return true
}

func (n *NetBird) Close() error {
	n.cancel()
	n.access.Lock()
	client, bridge := n.client, n.bridge
	n.client, n.bridge = nil, nil
	n.access.Unlock()
	if client == nil {
		return nil
	}
	err := client.Close()
	bridge.close()
	netBirdInstances.release(n)
	return err
}

// ready starts the client on first use and waits until the network can carry
// traffic to the destination. An invalid destination only waits for the network.
func (n *NetBird) ready(ctx context.Context, destination netip.Addr) (*netbird.Client, ipStack, error) {
	client, bridge, err := n.start()
	if err != nil {
		return nil, nil, err
	}
	for {
		snapshot := client.Snapshot()
		var (
			waiting string
			settled <-chan time.Time
			timer   *time.Timer
		)
		switch {
		case snapshot.Error != nil:
			return nil, nil, fmt.Errorf("netbird: %w", snapshot.Error)
		case snapshot.Online:
			stack := bridge.stack()
			if stack == nil {
				waiting = "waiting for an address"
				break
			}
			if !destination.IsValid() || snapshot.IsLocalAddress(destination) {
				return client, stack, nil
			}
			// Packets sent before the peer is connected are lost, which a DNS query
			// over UDP does not recover from. The route can precede its peer.
			if peer, _ := snapshot.Route(destination); peer != nil {
				switch snapshot.PeerConnection(peer.Key).State {
				case netbird.ConnectionDisconnected, netbird.ConnectionConnecting:
					waiting = "connecting to peer " + peer.FQDN
				default: // An idle peer needs a packet to connect.
					return client, stack, nil
				}
				break
			}
			remaining := netBirdSettleTime - time.Since(snapshot.OnlineSince)
			if remaining <= 0 {
				return nil, nil, fmt.Errorf("netbird: no route to %s (%d exit nodes available)", destination, len(snapshot.ExitNodes()))
			}
			waiting = "no route to " + destination.String() + " yet"
			timer = time.NewTimer(remaining)
			settled = timer.C
		case snapshot.Challenge != nil && n.login == nil:
			return nil, nil, errors.New("netbird: login required, open the URL in the log or set username and password")
		case snapshot.Challenge != nil:
			waiting = "signing in"
		default:
			waiting = "connecting to management"
		}
		if snapshot.LastError != nil {
			waiting += ": " + snapshot.LastError.Error()
		}

		select {
		case <-snapshot.Changed:
		case <-settled:
		case <-n.loginFailed:
			err = n.loginErr
		case <-n.ctx.Done():
			err = net.ErrClosed
		case <-ctx.Done():
			err = ctx.Err()
		}
		if timer != nil {
			timer.Stop()
		}
		if err != nil {
			return nil, nil, fmt.Errorf("netbird: %s: %w", waiting, err)
		}
	}
}

func (n *NetBird) start() (*netbird.Client, *netBirdBridge, error) {
	n.access.Lock()
	defer n.access.Unlock()
	if n.ctx.Err() != nil {
		return nil, nil, net.ErrClosed
	}
	if n.client != nil {
		return n.client, n.bridge, nil
	}
	if err := os.MkdirAll(n.option.StateDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("create netbird state directory: %w", err)
	}
	options, err := n.option.clientOptions()
	if err != nil {
		return nil, nil, err
	}
	netBirdInstances.claim(n)

	client := netbird.NewClient(options)
	bridge := newNetBirdBridge(n.ctx, n.name, func(packets [][]byte) { client.WritePackets(packets) }, n.option.IPStack, uint32(options.MTU))
	environment, watchInterfaces := newNetBirdEnvironment(n.name, n.dialer)
	err = client.Start(n.ctx, netbird.StartOptions{
		Environment:  environment,
		PeerDialer:   netBirdOverlayDialer{bridge},
		Configure:    bridge.configure,
		WriteInbound: bridge.writeInbound,
	})
	if err != nil {
		netBirdInstances.release(n)
		return nil, nil, fmt.Errorf("start netbird: %w", err)
	}
	n.client, n.bridge = client, bridge
	go watchInterfaces(n.ctx, client.Reconnect)
	if n.login != nil {
		go n.watchLogin(client)
	}
	return client, bridge, nil
}

// watchLogin answers every login challenge with the configured credentials.
func (n *NetBird) watchLogin(client *netbird.Client) {
	var (
		attempts int
		lastURL  string
		warned   bool
		backoff  = netBirdLoginMinBackoff
		retry    <-chan time.Time
	)
	for {
		snapshot := client.Snapshot()
		if snapshot.Registered {
			attempts, lastURL, backoff, retry = 0, "", netBirdLoginMinBackoff, nil
		}
		if challenge := snapshot.Challenge; challenge != nil && challenge.LocalURL != "" && challenge.LocalURL != lastURL && retry == nil {
			if attempts == netBirdLoginMaxAttempts {
				n.failLogin(fmt.Errorf("giving up after %d logins: %s", attempts, challenge.Error))
				return
			}
			attempts++
			log.Infoln("[NetBird](%s) signing in as %s", n.name, n.option.Username)
			err := n.login.Login(n.ctx, challenge.LocalURL)
			switch {
			case n.ctx.Err() != nil:
				return
			case errors.Is(err, login.ErrRejected):
				n.failLogin(err)
				return
			case err != nil:
				log.Warnln("[NetBird](%s) sign in failed, retrying in %s: %v", n.name, backoff, err)
				attempts-- // The network failed, not the login.
				retry = time.After(backoff)
				backoff = min(backoff*2, netBirdLoginMaxBackoff)
			default:
				log.Infoln("[NetBird](%s) signed in, registering this device", n.name)
				lastURL = challenge.LocalURL
			}
			continue
		}
		if snapshot.Challenge != nil && snapshot.Challenge.LocalURL == "" && !warned {
			warned = true
			log.Warnln("[NetBird](%s) cannot sign in: the local login callback is unavailable, another program may be using its port", n.name)
		}
		select {
		case <-snapshot.Changed:
		case <-retry:
			retry = nil
		case <-n.ctx.Done():
			return
		}
	}
}

// failLogin stops all further logins until the configuration is reloaded, so
// that wrong credentials cannot lock the account.
func (n *NetBird) failLogin(err error) {
	log.Errorln("[NetBird](%s) sign in stopped, fix the configuration and reload it: %v", n.name, err)
	n.loginErr = err
	close(n.loginFailed)
}

// netBirdDNSClient resolves through the servers that management assigns.
type netBirdDNSClient struct {
	outbound *NetBird
}

func (c netBirdDNSClient) Address() string {
	return "netbird://" + c.outbound.Name()
}

func (c netBirdDNSClient) ResetConnection() {}

func (c netBirdDNSClient) ExchangeContext(ctx context.Context, message *D.Msg) (*D.Msg, error) {
	if len(message.Question) == 0 {
		return nil, errors.New("should have one question at least")
	}
	client, _, err := c.outbound.ready(ctx, netip.Addr{})
	if err != nil {
		return nil, err
	}
	response, err := client.ExchangeDNS(ctx, message, true)
	if err != nil {
		return nil, fmt.Errorf("netbird dns: %w", err)
	}
	response.Id = message.Id
	return response, nil
}

// netBirdInstances tracks which outbound uses a state directory. The directory
// holds the identity of the device, which must not be online twice, but a
// configuration reload creates the new outbound long before the old one is
// collected.
var netBirdInstances = netBirdRegistry{owners: make(map[string]*NetBird)}

type netBirdRegistry struct {
	access sync.Mutex
	owners map[string]*NetBird
}

func (r *netBirdRegistry) claim(n *NetBird) {
	r.access.Lock()
	previous := r.owners[n.option.StateDir]
	r.owners[n.option.StateDir] = n
	r.access.Unlock()
	if previous != nil && previous != n {
		log.Infoln("[NetBird](%s) taking over the state directory from [%s]", n.name, previous.name)
		_ = previous.Close()
	}
}

func (r *netBirdRegistry) release(n *NetBird) {
	r.access.Lock()
	defer r.access.Unlock()
	if r.owners[n.option.StateDir] == n {
		delete(r.owners, n.option.StateDir)
	}
}
