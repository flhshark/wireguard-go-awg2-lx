package device_test

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
)

// TestHandshakeChoice proves that an initiation goes where the choice says, past
// the endpoint of the live session too (sing-box-lx SPEC 212). The server is
// reached over both families of the loopback.
func TestHandshakeChoice(t *testing.T) {
	t.Parallel()
	serverPrivate, serverPublic := generateTestKeyPair(t)
	clientPrivate, clientPublic := generateTestKeyPair(t)
	server, _ := startTestDevice(t, "server", serverPrivate, clientPublic, "10.0.0.2/32")
	defer server.Close()
	port := devicePort(t, server)
	inet4 := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	inet6 := netip.AddrPortFrom(netip.IPv6Loopback(), port)

	client, clientTUN := startTestDevice(t, "client", clientPrivate, serverPublic, "10.0.0.1/32")
	defer client.Close()
	var serverKey device.NoisePublicKey
	if err := serverKey.FromHex(serverPublic); err != nil {
		t.Fatal(err)
	}
	client.SetEndpointResolverFunc(func(device.NoisePublicKey) ([]conn.Endpoint, error) {
		var endpoints []conn.Endpoint
		for _, address := range []netip.AddrPort{inet4, inet6} {
			endpoint, err := client.Bind().ParseEndpoint(address.String())
			if err != nil {
				return nil, err
			}
			endpoints = append(endpoints, endpoint)
		}
		return endpoints, nil
	})
	var (
		want     atomic.Int32
		previous atomic.Pointer[string]
	)
	client.SetHandshakeChoiceFunc(func(peer device.NoisePublicKey, attempt uint32, current conn.Endpoint, candidates []conn.Endpoint) []conn.Endpoint {
		if !peer.Equals(serverKey) || len(candidates) != 2 {
			t.Errorf("unexpected call: %v, %d candidates", peer, len(candidates))
			return nil
		}
		address := ""
		if current != nil {
			address = current.DstToString()
		}
		previous.Store(&address)
		index := want.Load()
		return candidates[index : index+1]
	})
	peer, found := client.LookupActivePeer(serverKey)
	if !found {
		t.Fatal("missing server peer on client device")
	}
	for i, address := range []netip.AddrPort{inet4, inet6, inet4} {
		want.Store(int32(i % 2))
		if i > 0 {
			peer.ExpireCurrentKeypairs()
		}
		clientTUN.inbound <- buildTestPacket()
		waitForEndpoint(t, client, address, 15*time.Second)
	}
	if got := *previous.Load(); got != inet6.String() {
		t.Fatalf("the last choice was told that the session is at %q, want %v", got, inet6)
	}
}
