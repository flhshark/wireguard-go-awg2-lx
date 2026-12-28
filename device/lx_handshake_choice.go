package device

import "github.com/sagernet/wireguard-go/conn"

// HandshakeChoiceFunc narrows the endpoints one handshake initiation of a peer
// with a resolver goes to. attempt is the number of initiations of this
// handshake that have been left unanswered, current is where the peer is
// reached now (nil before the first answer), candidates are what the resolver
// gave. A nil result keeps the default: current and every candidate. The burst
// ahead of the initiation goes where the initiation goes; the data of a live
// session goes on to current until a valid reply comes from elsewhere.
//
// Like the resolver it runs on the goroutine that starts the handshake, has to
// be concurrent-safe and must not call back into [Device].
//
// lx: sing-box-lx SPEC 212
type HandshakeChoiceFunc func(peer NoisePublicKey, attempt uint32, current conn.Endpoint, candidates []conn.Endpoint) []conn.Endpoint

// SetHandshakeChoiceFunc sets the function above; nil clears it.
func (device *Device) SetHandshakeChoiceFunc(f HandshakeChoiceFunc) {
	if f == nil {
		device.handshakeChoiceFn.Store(nil)
		return
	}
	device.handshakeChoiceFn.Store(&f)
}

func (peer *Peer) chooseHandshakeEndpoints(candidates []conn.Endpoint) []conn.Endpoint {
	choose := peer.device.handshakeChoiceFn.Load()
	if choose == nil || len(candidates) == 0 {
		return nil
	}
	peer.endpoint.Lock()
	current := peer.endpoint.val
	peer.endpoint.Unlock()
	chosen := (*choose)(peer.handshake.remoteStatic, peer.timers.handshakeAttempts.Load(), current, candidates)
	if len(chosen) == 0 {
		return nil
	}
	return chosen
}
