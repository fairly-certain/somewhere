package gates

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Fleet is one catalogue and n authorities on one fake tailnet, each a forged-harness with
// its own fake LocalAPI, for the P7 catalogue rig (rust-r2.md, "What runs"). The catalogue is
// forge-cat.fake.ts.net; authority i is forge-a<i>.fake.ts.net.
//
// Every connection between harnesses comes from loopback, so a LocalAPI tells who is at the
// far end of one by the port it came from. The catalogue's far end has a hundred possible
// nodes, so each authority reaches the catalogue through a forwarder of its own, which tells
// the catalogue's LocalAPI the address of each connection it opens.
type Fleet struct {
	Tailnet      *FakeTailnet
	Catalogue    *Harness
	CatalogueAPI *LocalAPI
	Authorities  []*Harness
	// Forwards are the ports each authority reaches the catalogue at, by index.
	Forwards []int
}

// CatalogueNode and AuthorityNode are the fleet's nodes.
func (f *Fleet) CatalogueNode() FakeNode      { return f.Tailnet.Nodes[0] }
func (f *Fleet) AuthorityNode(i int) FakeNode { return f.Tailnet.Nodes[i+1] }

// StartFleet starts the catalogue with catalogue as more of its forge.yaml, then n
// authorities with authority(i) as more of each one's, all with --tailnet on one fake
// tailnet, and waits until each serves its peer routes.
func StartFleet(tb testing.TB, n int, catalogue string, authority func(i int) string) *Fleet {
	tb.Helper()
	dir := ShortDir(tb, "ff")
	names := []string{"cat"}
	for i := range n {
		names = append(names, fmt.Sprintf("a%04d", i))
	}
	tailnet := NewFakeTailnet(tb, dir, names...)
	f := &Fleet{Tailnet: tailnet}
	start := func(node FakeNode, config string) (*Harness, *LocalAPI) {
		api := tailnet.ServeLocalAPI(tb, node)
		approvals := pairApprovals
		h := Start(tb, Options{
			Config:    fmt.Sprintf("fleet:\n  local_name: %s\n  port: %d\n", strings.Split(node.Name, ".")[0], node.Port) + config,
			Approvals: &approvals,
			Args:      []string{"--tailnet", "--localapi", api.Socket, "--peer-roots", tailnet.Roots},
		})
		return h, api
	}
	f.Catalogue, f.CatalogueAPI = start(f.CatalogueNode(), catalogue)
	for i := range n {
		h, _ := start(f.AuthorityNode(i), authority(i))
		f.Authorities = append(f.Authorities, h)
	}
	// The forwarders take loopback ports only once every node listens on the port the
	// tailnet gave it, so none takes a node's.
	for i := range n {
		f.Forwards = append(f.Forwards, f.forward(tb, f.AuthorityNode(i)))
	}
	client := tailnet.Client()
	p := &Pair{Tailnet: tailnet}
	for _, node := range tailnet.Nodes {
		deadline := time.Now().Add(15 * time.Second)
		for {
			status, _, err := p.Hello(client, node, "")
			if err == nil && status == http.StatusOK {
				break
			}
			if time.Now().After(deadline) {
				tb.Fatalf("%s did not serve its peer routes within 15 s: %d %v", node.Name, status, err)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	return f
}

// forward serves a loopback port that carries each connection to the catalogue's listener,
// telling the catalogue's LocalAPI that node opened it, until the test ends.
func (f *Fleet) forward(tb testing.TB, node FakeNode) int {
	tb.Helper()
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	var open sync.WaitGroup
	tb.Cleanup(func() {
		_ = listener.Close()
		open.Wait()
	})
	target := f.CatalogueNode().address()
	open.Go(func() {
		for {
			in, err := listener.Accept()
			if err != nil {
				return
			}
			out, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", target)
			if err != nil {
				_ = in.Close()
				continue
			}
			f.CatalogueAPI.Learn(out.LocalAddr().String(), node)
			open.Go(func() { pipe(in, out) })
		}
	})
	return listener.Addr().(*net.TCPAddr).Port
}

// pipe copies both ways until either side ends, then closes both.
func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyTo := func(to, from net.Conn) {
		// Either side closing ends the copy; what it ended with is not the fleet's concern.
		_, _ = io.Copy(to, from)
		done <- struct{}{}
	}
	go copyTo(a, b)
	go copyTo(b, a)
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

// ForwardAddress is the address authority i enrols the catalogue at: the catalogue's name
// on authority i's forwarder.
func (f *Fleet) ForwardAddress(i int) string {
	return f.CatalogueNode().Name + ":" + strconv.Itoa(f.Forwards[i])
}
