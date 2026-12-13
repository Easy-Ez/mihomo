package outbound

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	ovpn "github.com/metacubex/mihomo/transport/openvpn"
)

func TestOpenVPNKeepalivePushedOverridesConfig(t *testing.T) {
	config := &ovpn.ClientConfig{PingInterval: 5 * time.Second, PingRestart: 30 * time.Second}

	ping, restart, source := openVPNKeepalive(config, nil)
	if ping != 5*time.Second || restart != 30*time.Second || source != "config" {
		t.Fatalf("without push: %s/%s (%s)", ping, restart, source)
	}

	ping, restart, source = openVPNKeepalive(config, &ovpn.PushReply{Ping: 10 * time.Second, PingRestart: 120 * time.Second})
	if ping != 10*time.Second || restart != 120*time.Second || source != "pushed" {
		t.Fatalf("pushed values must win: %s/%s (%s)", ping, restart, source)
	}

	ping, restart, source = openVPNKeepalive(config, &ovpn.PushReply{PingRestart: 120 * time.Second})
	if ping != 5*time.Second || restart != 120*time.Second || source != "ping config, ping-restart pushed" {
		t.Fatalf("partial push: %s/%s (%s)", ping, restart, source)
	}

	ping, restart, _ = openVPNKeepalive(&ovpn.ClientConfig{}, &ovpn.PushReply{Ping: 10 * time.Second, PingRestart: 60 * time.Second})
	if ping != 10*time.Second || restart != 60*time.Second {
		t.Fatalf("unconfigured keepalive must adopt pushed values: %s/%s", ping, restart)
	}
}

func TestRunOpenVPNPingLoopNoSkippedInterval(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const pingInterval = 40 * time.Millisecond
	var lastSend atomic.Int64
	lastSend.Store(time.Now().UnixNano())

	pingTimes := make(chan time.Time, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runOpenVPNPingLoop(
			ctx,
			pingInterval,
			func() time.Duration {
				return time.Since(time.Unix(0, lastSend.Load()))
			},
			func(context.Context) error {
				// Simulate WritePing updating lastSend slightly after the timer fires.
				time.Sleep(1 * time.Millisecond)
				now := time.Now()
				lastSend.Store(now.UnixNano())
				pingTimes <- now
				return nil
			},
			nil,
			nil,
		)
	}()

	var got []time.Time
	deadline := time.After(400 * time.Millisecond)
	for len(got) < 3 {
		select {
		case ts := <-pingTimes:
			got = append(got, ts)
		case <-deadline:
			t.Fatalf("expected 3 pings within 400ms, got %d", len(got))
		}
	}
	cancel()
	<-done

	for i := 1; i < len(got); i++ {
		gap := got[i].Sub(got[i-1])
		// Old Ticker implementation doubled this to >= 2*pingInterval (80ms).
		if gap >= pingInterval*2-10*time.Millisecond {
			t.Fatalf("ping gap %d skipped an interval: got %s (pingInterval=%s)", i, gap, pingInterval)
		}
	}
}

func TestRunOpenVPNPingRestartLoopPreciseTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const pingRestart = 120 * time.Millisecond
	var lastRecv atomic.Int64
	startTime := time.Now()
	lastRecv.Store(startTime.UnixNano())

	// Simulate receiving one packet halfway through the first pingRestart window,
	// then going silent. Timeout should fire at ~180ms (60ms + 120ms), NOT 240ms.
	go func() {
		time.Sleep(60 * time.Millisecond)
		lastRecv.Store(time.Now().UnixNano())
	}()

	timedOut := runOpenVPNPingRestartLoop(
		ctx,
		pingRestart,
		func() time.Duration {
			return time.Since(time.Unix(0, lastRecv.Load()))
		},
		nil,
	)
	elapsed := time.Since(startTime)
	if !timedOut {
		t.Fatal("expected ping-restart timeout")
	}
	if elapsed < 150*time.Millisecond {
		t.Fatalf("ping-restart fired too early: %s", elapsed)
	}
	// Old Ticker implementation would wait until 2*pingRestart = 240ms.
	if elapsed >= 230*time.Millisecond {
		t.Fatalf("ping-restart delayed near 2x window: %s", elapsed)
	}
}

func TestOpenVPNScheduleReconnectSingleShotAndCooldown(t *testing.T) {
	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()

	var attempts atomic.Int32
	attempted := make(chan struct{}, 4)

	o := &OpenVPN{
		Base:              NewBase(BaseOption{Name: "test-ovpn"}),
		runCtx:            runCtx,
		runCancel:         runCancel,
		reconnectDelay:    20 * time.Millisecond,
		reconnectCooldown: 200 * time.Millisecond,
		reconnectFn: func(context.Context) error {
			attempts.Add(1)
			attempted <- struct{}{}
			return errors.New("simulated failure")
		},
	}

	// Trigger twice within cooldown; only one reconnect attempt should execute,
	// and failure must NOT trigger a retry loop.
	o.scheduleReconnect("ping-restart timeout")
	o.scheduleReconnect("server exit notify")

	select {
	case <-attempted:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expected single background reconnect attempt")
	}

	time.Sleep(100 * time.Millisecond)
	if got := attempts.Load(); got != 1 {
		t.Fatalf("expected exactly 1 reconnect attempt, got %d", got)
	}
}

