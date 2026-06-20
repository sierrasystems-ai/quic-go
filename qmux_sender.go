package quic

import (
	"net"

	"github.com/quic-go/quic-go/internal/protocol"
)

type qmuxSender struct {
	queue       chan queueEntry
	closeCalled chan struct{}
	runStopped  chan struct{}
	available   chan struct{}
	conn        sendConn
	state       *qmuxState
}

var _ sender = &qmuxSender{}

func newQMuxSender(conn sendConn, state *qmuxState) sender {
	return &qmuxSender{
		conn:        conn,
		state:       state,
		runStopped:  make(chan struct{}),
		closeCalled: make(chan struct{}),
		available:   make(chan struct{}, 1),
		queue:       make(chan queueEntry, sendQueueCapacity),
	}
}

func (s *qmuxSender) Send(p *packetBuffer, gsoSize uint16, ecn protocol.ECN) {
	select {
	case s.queue <- queueEntry{buf: p, gsoSize: gsoSize, ecn: ecn}:
		if len(s.queue) == sendQueueCapacity {
			select {
			case <-s.available:
			default:
			}
		}
	case <-s.runStopped:
	default:
		panic("qmuxSender.Send would have blocked")
	}
}

func (s *qmuxSender) SendProbe(p *packetBuffer, _ net.Addr, _ packetInfo) {
	p.Release()
}

func (s *qmuxSender) Run() error {
	defer close(s.runStopped)
	var shouldClose bool
	for {
		if shouldClose && len(s.queue) == 0 {
			return nil
		}
		select {
		case <-s.closeCalled:
			s.closeCalled = nil
			shouldClose = true
		case e := <-s.queue:
			if err := s.conn.Write(e.buf.Data, e.gsoSize, e.ecn); err != nil {
				return err
			}
			s.state.queueFramesForWrittenBuffer(e.buf)
			e.buf.Release()
			select {
			case s.available <- struct{}{}:
			default:
			}
		}
	}
}

func (s *qmuxSender) WouldBlock() bool {
	return len(s.queue) == sendQueueCapacity
}

func (s *qmuxSender) Available() <-chan struct{} {
	return s.available
}

func (s *qmuxSender) Close() {
	close(s.closeCalled)
	<-s.runStopped
}
