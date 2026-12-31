//go:build with_gvisor && !no_netbird

package outbound

// This file is the only place where the sagernet/sing types of sing-netbird
// meet mihomo. Everything behind it exchanges plain IP packets.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/sagernet/sing-netbird"
	"github.com/sagernet/sing/common/buf"
	singControl "github.com/sagernet/sing/common/control"
	singM "github.com/sagernet/sing/common/metadata"
)

const netBirdInterfaceInterval = 5 * time.Second

// netBirdBridge moves IP packets between the NetBird tunnel and an ipStack.
type netBirdBridge struct {
	ctx    context.Context
	name   string
	send   func(packets [][]byte) // must not keep the packets
	option IPStackOption
	mtu    uint32

	addresses []netip.Prefix // only accessed by configure
	current   atomic.Pointer[netBirdStack]
}

type netBirdStack struct {
	ipStack
}

func newNetBirdBridge(ctx context.Context, name string, send func(packets [][]byte), option IPStackOption, mtu uint32) *netBirdBridge {
	return &netBirdBridge{ctx: ctx, name: name, send: send, option: option, mtu: mtu}
}

func (b *netBirdBridge) stack() ipStack {
	if current := b.current.Load(); current != nil {
		return current.ipStack
	}
	return nil
}

func (b *netBirdBridge) replace(next *netBirdStack) {
	if previous := b.current.Swap(next); previous != nil {
		// Closing waits for the connections of the stack, which must not hold up the client.
		go previous.Close()
	}
}

func (b *netBirdBridge) close() {
	b.replace(nil)
}

// configure is called by the client whenever the interface configuration
// changes. An ipStack cannot change its addresses, so it is replaced. Routes are
// ignored because the tunnel itself selects the peer of every packet.
func (b *netBirdBridge) configure(config netbird.InterfaceConfig) error {
	addresses := make([]netip.Prefix, 0, len(config.Addresses))
	for _, prefix := range config.Addresses {
		address := prefix.Addr().Unmap()
		addresses = append(addresses, netip.PrefixFrom(address, address.BitLen()))
	}
	if slices.Equal(addresses, b.addresses) {
		return nil
	}
	b.addresses = nil
	b.replace(nil)
	if len(addresses) == 0 {
		return nil
	}
	stack, err := newIPStack(b.option, addresses, b.mtu)
	if err != nil {
		return fmt.Errorf("create stack device: %w", err)
	}
	if err = stack.Start(); err != nil {
		_ = stack.Close()
		return fmt.Errorf("start stack device: %w", err)
	}
	next := &netBirdStack{stack}
	b.addresses = addresses
	b.replace(next)
	go b.writeOutbound(next)
	return nil
}

func (b *netBirdBridge) writeOutbound(stack *netBirdStack) {
	batch := max(stack.BatchSize(), 1)
	buffers := make([][]byte, batch)
	for i := range buffers {
		buffers[i] = make([]byte, b.mtu)
	}
	sizes := make([]int, batch)
	packets := make([][]byte, 0, batch)
	for {
		count, err := stack.Read(buffers, sizes, 0)
		if err != nil {
			if b.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, os.ErrClosed) {
				log.Errorln("[NetBird](%s) error reading from stack device: %v", b.name, err)
			}
			return
		}
		packets = packets[:0]
		for i := range count {
			if sizes[i] > 0 {
				packets = append(packets, buffers[i][:sizes[i]])
			}
		}
		b.send(packets)
	}
}

// writeInbound takes ownership of the packets.
func (b *netBirdBridge) writeInbound(packets []*buf.Buffer) error {
	defer buf.ReleaseMulti(packets)
	stack := b.stack()
	if stack == nil {
		return nil
	}
	for _, packet := range packets {
		// Neither stack keeps the buffer. Errors only mean that the stack is being replaced.
		_, _ = stack.Write([][]byte{packet.Bytes()}, 0)
	}
	return nil
}

// netBirdOverlayDialer lets the client reach the DNS servers inside the network.
type netBirdOverlayDialer struct {
	bridge *netBirdBridge
}

func (d netBirdOverlayDialer) DialContext(ctx context.Context, network string, destination singM.Socksaddr) (net.Conn, error) {
	stack := d.bridge.stack()
	if stack == nil {
		return nil, netbird.ErrNotReady
	}
	return ipStackNetDialer{stack: stack}.DialContext(ctx, network, destination.String())
}

func (d netBirdOverlayDialer) ListenPacket(ctx context.Context, _ singM.Socksaddr) (net.PacketConn, error) {
	stack := d.bridge.stack()
	if stack == nil {
		return nil, netbird.ErrNotReady
	}
	return stack.ListenUDP(ctx, "udp", netip.AddrPort{})
}

// netBirdUnderlayDialer carries the traffic of the client itself, so that
// interface-name, routing-mark and dialer-proxy apply to it.
type netBirdUnderlayDialer struct {
	dialer C.Dialer
}

func (d netBirdUnderlayDialer) DialContext(ctx context.Context, network string, destination singM.Socksaddr) (net.Conn, error) {
	return d.dialer.DialContext(ctx, network, destination.String())
}

func (d netBirdUnderlayDialer) ListenPacket(ctx context.Context, destination singM.Socksaddr) (net.PacketConn, error) {
	network := "udp"
	var remote netip.AddrPort
	if address := destination.Addr.Unmap(); address.IsValid() {
		if address.Is4() {
			network = "udp4"
		} else {
			network = "udp6"
		}
		if !address.IsUnspecified() {
			remote = netip.AddrPortFrom(address, destination.Port)
		}
	}
	return d.dialer.ListenPacket(ctx, network, "", remote)
}

// newNetBirdEnvironment returns the environment of a client and the function
// that watches the network interfaces for it.
func newNetBirdEnvironment(name string, underlay C.Dialer) (netbird.Environment, func(ctx context.Context, onChange func())) {
	finder := singControl.NewInterfaceFinder(netBirdInterfaces)
	if err := finder.Update(); err != nil {
		log.Warnln("[NetBird](%s) list network interfaces: %v", name, err)
	}
	lookup := func(ctx context.Context, domain string) ([]netip.Addr, error) {
		return resolver.LookupIPWithResolver(ctx, domain, resolver.ProxyServerHostResolver)
	}
	dialer := netBirdUnderlayDialer{underlay}
	service := netbird.Service{Dialer: dialer, Lookup: lookup, TLSConfig: netBirdTLSConfig()}
	environment := netbird.Environment{
		Logger:  netBirdLogger{prefix: "[NetBird](" + name + ") "},
		Host:    netbird.Host{Dialer: dialer, Lookup: lookup, InterfaceFinder: finder},
		Control: service,
		Relay:   service,
		Peer:    netbird.PeerEnvironment{UDPDetour: dialer, Lookup: lookup, InterfaceFinder: finder},
	}
	watch := func(ctx context.Context, onChange func()) {
		ticker := time.NewTicker(netBirdInterfaceInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			previous := finder.Interfaces()
			if err := finder.Update(); err != nil {
				log.Debugln("[NetBird](%s) list network interfaces: %v", name, err)
				continue
			}
			if !slices.EqualFunc(previous, finder.Interfaces(), singControl.Interface.Equals) {
				log.Debugln("[NetBird](%s) network changed, reconnecting", name)
				onChange()
			}
		}
	}
	return environment, watch
}

// netBirdInterfaces lists the interfaces to report to management. It leaves out
// point-to-point interfaces, which are tunnels such as the TUN of mihomo.
func netBirdInterfaces() ([]singControl.Interface, error) {
	interfaces, err := iface.Interfaces()
	if err != nil {
		return nil, err
	}
	result := make([]singControl.Interface, 0, len(interfaces))
	for _, it := range interfaces {
		if it.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		result = append(result, singControl.Interface{
			Index:        it.Index,
			MTU:          it.MTU,
			Name:         it.Name,
			HardwareAddr: it.HardwareAddr,
			Flags:        it.Flags,
			Addresses:    it.Addresses,
		})
	}
	slices.SortFunc(result, func(a, b singControl.Interface) int { return strings.Compare(a.Name, b.Name) })
	return result, nil
}

type netBirdLogger struct {
	prefix string
}

func (l netBirdLogger) format(args []any) string { return l.prefix + fmt.Sprint(args...) }

func (l netBirdLogger) Trace(...any)      {}
func (l netBirdLogger) Debug(args ...any) { log.Debugln("%s", l.format(args)) }
func (l netBirdLogger) Info(args ...any)  { log.Infoln("%s", l.format(args)) }
func (l netBirdLogger) Warn(args ...any)  { log.Warnln("%s", l.format(args)) }
func (l netBirdLogger) Error(args ...any) { log.Errorln("%s", l.format(args)) }
func (l netBirdLogger) Fatal(args ...any) { log.Errorln("%s", l.format(args)) }
func (l netBirdLogger) Panic(args ...any) { log.Errorln("%s", l.format(args)) }

func (l netBirdLogger) TraceContext(context.Context, ...any)        {}
func (l netBirdLogger) DebugContext(_ context.Context, args ...any) { l.Debug(args...) }
func (l netBirdLogger) InfoContext(_ context.Context, args ...any)  { l.Info(args...) }
func (l netBirdLogger) WarnContext(_ context.Context, args ...any)  { l.Warn(args...) }
func (l netBirdLogger) ErrorContext(_ context.Context, args ...any) { l.Error(args...) }
func (l netBirdLogger) FatalContext(_ context.Context, args ...any) { l.Fatal(args...) }
func (l netBirdLogger) PanicContext(_ context.Context, args ...any) { l.Panic(args...) }
