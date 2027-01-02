// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"bytes"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/frame"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// Packets and repairs are read where they lay, and nothing of them is kept there.
func TestAlongIsReadInPlace(t *testing.T) {
	psk, caps := make([]byte, 32), crypto.Capabilities&^crypto.CapPQ|crypto.CapAlong
	init, _ := crypto.NewInitiator(psk)
	resp := crypto.NewResponder(psk)
	init.Announce(caps)
	resp.Announce(caps)
	hello, _ := init.Hello()
	reply, theirs, err1 := resp.Accept(hello)
	ours, err2 := init.Finish(reply)
	if err1 != nil || err2 != nil {
		t.Fatalf("handshake: %v / %v", err1, err2)
	}
	tx, _ := New(ours, sizing.Window{}, 1452, sizing.Auto)
	rx, _ := New(theirs, sizing.Window{}, 1452, sizing.Auto)
	tx.EnableFEC(8, 2)
	rx.EnableFEC(8, 2)

	now, buf, got := time.Now(), make([]byte, 2048), [][]byte(nil)
	var room [8]Event
	take := func(evs []Event, err error) {
		clear(buf)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range evs {
			if ev.Type == EventData {
				got = append(got, ev.Data)
			}
		}
	}
	var want [][]byte
	for i, n := range []int{900, 2400, 900} { // second is fragmented; its second fragment and the third are dropped
		want = append(want, bytes.Repeat([]byte{byte(i + 1)}, n))
		pkts, err := tx.Encode(want[i])
		if err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			evs, _, _, err := rx.DecodeOn(room[:0], buf[:copy(buf, pkts[0])], now)
			take(evs, err)
		}
	}
	if _, rec := rx.Delivery(); len(got) != 1 || rec != 0 {
		t.Fatalf("before repairs: delivered=%d recovered=%d, want 1 and 0", len(got), rec)
	}
	tx.mu.Lock()
	last, k := tx.along.sent.Next()-1, int(tx.along.sent.Next())
	how, coded := tx.along.sent.Repair(last, k, 1, alongReads)
	for range 4 {
		take(rx.DecodeInto(room[:0], buf[:copy(buf, tx.repairAlong(last, k, 1, alongReads, now)[0])], now))
	}
	tx.mu.Unlock()
	if _, rec := rx.Delivery(); rec == 0 || len(got) != 3 || !bytes.Equal(got[0], want[0]) || !bytes.Equal(got[1], want[1]) || !bytes.Equal(got[2], want[2]) {
		t.Fatalf("after repairs: delivered=%d recovered=%d", len(got), rec)
	}

	rx.TellNow()
	rawSrc, rawRep := make([]byte, frame.SourceHdr+900), frame.BuildRepair(uint16(last), how, coded, 0)
	frame.PutSource(rawSrc, 0)
	measure := func(pl []byte, fn func([]byte) error) float64 {
		pkts, i := make([][]byte, 21), 0
		for j := range pkts {
			pkts[j] = tx.sess.Seal(pl)
		}
		return testing.AllocsPerRun(20, func() {
			if err := fn(pkts[i]); err != nil {
				t.Fatal(err)
			}
			i++
		})
	}
	open := func(p []byte) error { _, _, err := rx.sess.OpenPacketIn(p); return err }
	check := func(pl []byte, dec func([]byte) error) {
		if base, got := measure(pl, open), measure(pl, dec); got != base {
			t.Errorf("type %#x: decode %.1f allocs, open %.1f", frame.TypeOf(pl), got, base)
		}
	}
	check(rawSrc, func(p []byte) error { _, _, _, err := rx.DecodeOn(room[:0], p, now); return err })
	check(rawRep, func(p []byte) error { _, err := rx.DecodeInto(room[:0], p, now); return err })
}
