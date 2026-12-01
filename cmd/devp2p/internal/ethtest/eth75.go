// Copyright 2026 The go-ethereum Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

package ethtest

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/internal/utesting"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/rlp"
)

// eth/75 (EIP-8437) extends eth/74 with aggregate proof wrappers [transactions, deps,
// recursive-stark], coverage hints, tx-id manifests and compact retrieval.
// go-ethereum does not implement it, so its messages are defined here.

const (
	getProofWrapperManifests75Msg = 0x1b
	proofWrapperManifests75Msg    = 0x1c

	maxAnnounced75 = 64
	maxRequested75 = 32
	// maxAnnouncementBytes75 bounds a NewProofWrapperHashes payload: 64 entries of the largest
	// encoding.
	maxAnnouncementBytes75 = 6787

	// noPenaltyWindow is how long a test waits for a disconnection that must not come.
	noPenaltyWindow = 3 * time.Second
	// repeatedFailures75 is how many aggregate failures a test repeats on one connection.
	repeatedFailures75 = 5
)

// wrapperAnnouncement75 is a NewProofWrapperHashes entry [length, hash, deps-hash, txs-hash,
// flags].
type wrapperAnnouncement75 struct {
	Length   uint64
	Hash     common.Hash
	DepsHash common.Hash
	TxsHash  common.Hash
	Flags    uint64
}

type getProofWrappersPacket75 struct {
	RequestId uint64
	Compact   uint64
	Hashes    []common.Hash
}

type servedWrapper75 struct {
	Hash    common.Hash
	Wrapper rlp.RawValue
}

type proofWrappersPacket75 struct {
	RequestId uint64
	Wrappers  []servedWrapper75
}

type getManifestsPacket75 struct {
	RequestId uint64
	Hashes    []common.Hash
}

type servedManifest75 struct {
	Hash     common.Hash
	TxHashes []common.Hash
}

type manifestsPacket75 struct {
	RequestId uint64
	Manifests []servedManifest75
}

// Eth75Tests returns the eth/75 (EIP-8437) proof wrapper tests. The node must aggregate its
// mempool on a chain with EIP-8288 active, such as the genesis in testdata/eip8512. Each
// test passes without checking anything if the node does not offer eth/75.
func (s *Suite) Eth75Tests() []utesting.Test {
	return []utesting.Test{
		{Name: "Eth75Status", Fn: s.TestEth75Status},
		{Name: "ServeUnannouncedWrappers", Fn: s.TestServeUnannouncedWrappers},
		{Name: "ServeUnannouncedManifests", Fn: s.TestServeUnannouncedManifests},
		{Name: "FetchAnnouncedWrapper", Fn: s.TestFetchAnnouncedWrapper},
		{Name: "InvalidProofNoPenalty", Fn: s.TestInvalidProofNoPenalty},
		{Name: "FalseHintDisconnects", Fn: s.TestFalseHintDisconnects},
		{Name: "UnrequestedWrapperDisconnects", Fn: s.TestUnrequestedWrapperDisconnects},
		{Name: "EmptyResponseNoPenalty", Fn: s.TestEmptyResponseNoPenalty},
		{Name: "CompactCacheMissRetriesFull", Fn: s.TestCompactCacheMissRetriesFull},
		{Name: "ReferenceInFullResponseDisconnects", Fn: s.TestReferenceInFullResponseDisconnects},
		{Name: "MalformedAnnouncementDisconnects", Fn: s.TestMalformedAnnouncementDisconnects},
		{Name: "BlobCarryingWrapperNoPenalty", Fn: s.TestBlobCarryingWrapperNoPenalty},
		{Name: "ElidedFrameBlobTxNoCellsBeforeValidation", Fn: s.TestElidedFrameBlobTxNoCellsBeforeValidation},
		{Name: "CorrectBlobFlagNoPenalty", Fn: s.TestCorrectBlobFlagNoPenalty},
		{Name: "FalseBlobFlagDisconnects", Fn: s.TestFalseBlobFlagDisconnects},
		{Name: "ReservedFlagBitsNotFetched", Fn: s.TestReservedFlagBitsNotFetched},
		{Name: "MaxSizeAnnouncementFetched", Fn: s.TestMaxSizeAnnouncementFetched},
		{Name: "RepeatedAggregateFailuresNoPenalty", Fn: s.TestRepeatedAggregateFailuresNoPenalty},
		{Name: "RetainedProofFailureNoPenalty", Fn: s.TestRetainedProofFailureNoPenalty},
	}
}

func (s *Suite) TestEth75Status(t *utesting.T) {
	t.Log(`This test offers eth/75 and checks that the node negotiates it and completes the
status exchange on it.`)
	if conn := s.dialEth75(t); conn != nil {
		conn.Close()
	}
}

func (s *Suite) TestServeUnannouncedWrappers(t *utesting.T) {
	t.Log(`This test requests wrappers the node never announced. It must treat them as
unavailable and answer empty, echoing the request id, without disconnecting.`)
	conn := s.dialEth75(t)
	if conn == nil {
		return
	}
	defer conn.Close()
	if err := conn.checkAlive75(); err != nil {
		t.Fatal(err)
	}
}

func (s *Suite) TestServeUnannouncedManifests(t *utesting.T) {
	t.Log(`This test requests the manifests of wrappers the node never announced. It must
answer empty, echoing the request id.`)
	conn := s.dialEth75(t)
	if conn == nil {
		return
	}
	defer conn.Close()
	id := randomRequestID()
	if err := conn.Write(ethProto, getProofWrapperManifests75Msg, &getManifestsPacket75{RequestId: id, Hashes: []common.Hash{randomHash()}}); err != nil {
		t.Fatal(err)
	}
	data, err := conn.readEthMsg(proofWrapperManifests75Msg, time.Now().Add(timeout))
	if err != nil {
		t.Fatalf("no ProofWrapperManifests response: %v", err)
	}
	var resp manifestsPacket75
	if err := rlp.DecodeBytes(data, &resp); err != nil {
		t.Fatalf("invalid ProofWrapperManifests: %v", err)
	}
	if resp.RequestId != id || len(resp.Manifests) != 0 {
		t.Fatalf("response %d with %d manifests, want %d with none", resp.RequestId, len(resp.Manifests), id)
	}
}

func (s *Suite) TestFetchAnnouncedWrapper(t *utesting.T) {
	t.Log(`This test announces a wrapper. The node must request it with GetProofWrappers,
naming its hash among at most 32 distinct hashes, with compact 0 or 1.`)
	conn := s.dialEth75(t)
	if conn == nil {
		return
	}
	defer conn.Close()
	f := newFixture75(wrapperOptions75{})
	req := conn.announceAndAwaitRequest75(t, f.announcement())
	if !slices.Contains(req.Hashes, f.hash) {
		t.Fatalf("node requested %v, not the announced %v", req.Hashes, f.hash)
	}
}

func (s *Suite) TestInvalidProofNoPenalty(t *utesting.T) {
	t.Log(`This test serves an announced wrapper whose hints and dependencies match but whose proof
does not verify. The node must discard it without penalizing the peer, and must not
fetch it again when it is announced again.`)
	conn := s.dialEth75(t)
	if conn == nil {
		return
	}
	defer conn.Close()
	f := newFixture75(wrapperOptions75{corruptProof: true})
	req := conn.announceAndAwaitRequest75(t, f.announcement())
	if err := conn.serveWrappers75(req, func(common.Hash) []byte { return f.wrapper }); err != nil {
		t.Fatal(err)
	}
	if err := conn.checkAlive75(); err != nil {
		t.Fatalf("node penalized a proof failure: %v", err)
	}
	if err := conn.announce75(f.announcement()); err != nil {
		t.Fatal(err)
	}
	if data, err := conn.readEthMsg(getProofWrappersMsg, time.Now().Add(noPenaltyWindow)); err == nil {
		var again getProofWrappersPacket75
		if rlp.DecodeBytes(data, &again) == nil && slices.Contains(again.Hashes, f.hash) {
			t.Fatal("node fetched a wrapper it already discarded")
		}
	}
}

func (s *Suite) TestFalseHintDisconnects(t *utesting.T) {
	t.Log(`This test announces a wrapper with a false deps-hash and serves the real wrapper.
The mismatch must make the node disconnect, before and regardless of proof validity.`)
	conn := s.dialEth75(t)
	if conn == nil {
		return
	}
	defer conn.Close()
	f := newFixture75(wrapperOptions75{})
	ann := f.announcement()
	ann.DepsHash = randomHash()
	req := conn.announceAndAwaitRequest75(t, ann)
	if err := conn.serveWrappers75(req, func(common.Hash) []byte { return f.wrapper }); err != nil {
		t.Fatal(err)
	}
	if err := conn.expectDisconnect75(); err != nil {
		t.Fatal(err)
	}
}

func (s *Suite) TestUnrequestedWrapperDisconnects(t *utesting.T) {
	t.Log(`This test answers the node's wrapper request with an entry for a hash it did not
request. An unmatched response must make the node disconnect.`)
	conn := s.dialEth75(t)
	if conn == nil {
		return
	}
	defer conn.Close()
	f := newFixture75(wrapperOptions75{})
	req := conn.announceAndAwaitRequest75(t, f.announcement())
	resp := &proofWrappersPacket75{RequestId: req.RequestId, Wrappers: []servedWrapper75{{Hash: randomHash(), Wrapper: f.wrapper}}}
	if err := conn.Write(ethProto, proofWrappersMsg, resp); err != nil {
		t.Fatal(err)
	}
	if err := conn.expectDisconnect75(); err != nil {
		t.Fatal(err)
	}
}

func (s *Suite) TestEmptyResponseNoPenalty(t *utesting.T) {
	t.Log(`This test answers the node's wrapper request with an empty response, as a peer
whose serving budget is spent does. The node must not penalize it.`)
	conn := s.dialEth75(t)
	if conn == nil {
		return
	}
	defer conn.Close()
	f := newFixture75(wrapperOptions75{})
	req := conn.announceAndAwaitRequest75(t, f.announcement())
	if err := conn.Write(ethProto, proofWrappersMsg, &proofWrappersPacket75{RequestId: req.RequestId}); err != nil {
		t.Fatal(err)
	}
	if err := conn.checkAlive75(); err != nil {
		t.Fatalf("node penalized an empty response: %v", err)
	}
}

func (s *Suite) TestCompactCacheMissRetriesFull(t *utesting.T) {
	t.Log(`This test answers a compact wrapper request with a reference to a transaction
encoding the node cannot hold. The node must discard it without penalty and retry with
compact 0 and a fresh request id.`)
	conn := s.dialEth75(t)
	if conn == nil {
		return
	}
	defer conn.Close()
	f := newFixture75(wrapperOptions75{})
	req := conn.announceAndAwaitRequest75(t, f.announcement())
	if req.Compact != 1 {
		t.Logf("node requested in full, so it cannot miss its cache; skipping")
		return
	}
	if err := conn.serveWrappers75(req, func(common.Hash) []byte { return f.compact(t) }); err != nil {
		t.Fatal(err)
	}
	retry := conn.awaitRequest75(t)
	if retry.Compact != 0 || retry.RequestId == req.RequestId || !slices.Contains(retry.Hashes, f.hash) {
		t.Fatalf("retry %d compact %d for %v, want a fresh id, compact 0 and %v", retry.RequestId, retry.Compact, retry.Hashes, f.hash)
	}
}

func (s *Suite) TestReferenceInFullResponseDisconnects(t *utesting.T) {
	t.Log(`This test answers a compact request with a reference the node cannot resolve, then
answers its full retry with the same reference. A reference in a compact 0 response is
malformed and must make the node disconnect.`)
	conn := s.dialEth75(t)
	if conn == nil {
		return
	}
	defer conn.Close()
	f := newFixture75(wrapperOptions75{})
	req := conn.announceAndAwaitRequest75(t, f.announcement())
	if req.Compact == 1 {
		if err := conn.serveWrappers75(req, func(common.Hash) []byte { return f.compact(t) }); err != nil {
			t.Fatal(err)
		}
		req = conn.awaitRequest75(t)
	}
	if err := conn.serveWrappers75(req, func(common.Hash) []byte { return f.compact(t) }); err != nil {
		t.Fatal(err)
	}
	if err := conn.expectDisconnect75(); err != nil {
		t.Fatal(err)
	}
}

func (s *Suite) TestMalformedAnnouncementDisconnects(t *utesting.T) {
	t.Log(`This test sends announcements that break EIP-8437's transport rules: more than 64
entries, and hashes out of order. Each must make the node disconnect.`)
	for _, tc := range []struct {
		name string
		anns func() []wrapperAnnouncement75
	}{
		{"too many", func() []wrapperAnnouncement75 { return sortedAnnouncements75(maxAnnounced75 + 1) }},
		{"unordered", func() []wrapperAnnouncement75 {
			anns := sortedAnnouncements75(2)
			anns[0], anns[1] = anns[1], anns[0]
			return anns
		}},
	} {
		conn := s.dialEth75(t)
		if conn == nil {
			return
		}
		if err := conn.Write(ethProto, newProofWrapperHashesMsg, tc.anns()); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		err := conn.expectDisconnect75()
		conn.Close()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}

func (s *Suite) TestBlobCarryingWrapperNoPenalty(t *utesting.T) {
	t.Log(`This test serves an announced wrapper of a blob-carrying transaction, its blob data
elided while its commitment and cell proofs remain, with a proof that does not verify.
The node must accept the elided form on the wire and discard the wrapper for its proof,
without penalizing the peer or fetching it again.`)
	conn := s.dialEth75(t)
	if conn == nil {
		return
	}
	defer conn.Close()
	f := newFixture75(wrapperOptions75{blob: true, corruptProof: true})
	req := conn.announceAndAwaitRequest75(t, f.announcement())
	if err := conn.serveWrappers75(req, func(common.Hash) []byte { return f.wrapper }); err != nil {
		t.Fatal(err)
	}
	if err := conn.checkAlive75(); err != nil {
		t.Fatalf("node penalized a blob-carrying wrapper: %v", err)
	}
	if err := conn.announce75(f.announcement()); err != nil {
		t.Fatal(err)
	}
	if data, err := conn.readEthMsg(getProofWrappersMsg, time.Now().Add(noPenaltyWindow)); err == nil {
		var again getProofWrappersPacket75
		if rlp.DecodeBytes(data, &again) == nil && slices.Contains(again.Hashes, f.hash) {
			t.Fatal("node fetched a blob-carrying wrapper it already discarded")
		}
	}
}

func (s *Suite) TestCorrectBlobFlagNoPenalty(t *utesting.T) {
	t.Log(`This test announces a wrapper of a plain transaction with flags 0 and, on another
connection, one of a blob-carrying transaction with flags 1, and serves each with a proof that
verifies. Each flag matches the wrapper, so the node must not disconnect.`)
	for _, blob := range []bool{false, true} {
		if !s.serveWithoutPenalty75(t, newFixture75(wrapperOptions75{blob: blob})) {
			return
		}
	}
}

func (s *Suite) TestFalseBlobFlagDisconnects(t *utesting.T) {
	t.Log(`This test announces a plain wrapper with the blob flag set and serves it with a proof
that verifies, then, on another connection, a blob-carrying wrapper with the flag clear served
with a proof that does not. A false flag is a hint mismatch: the node must disconnect, before
and regardless of proof validity.`)
	for _, opts := range []wrapperOptions75{{}, {blob: true, corruptProof: true}} {
		conn := s.dialEth75(t)
		if conn == nil {
			return
		}
		f := newFixture75(opts)
		ann := f.announcement()
		ann.Flags ^= blobFlag75
		req := conn.announceAndAwaitRequest75(t, ann)
		if err := conn.serveWrappers75(req, func(common.Hash) []byte { return f.wrapper }); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		err := conn.expectDisconnect75()
		conn.Close()
		if err != nil {
			t.Fatalf("blob %v announced with flags %d: %v", opts.blob, ann.Flags, err)
		}
	}
}

func (s *Suite) TestReservedFlagBitsNotFetched(t *utesting.T) {
	t.Log(`This test announces a plain wrapper with flags 0x02 and, on another connection, a
blob-carrying wrapper with flags 0x03: a correct blob bit and a reserved bit set. The node must
reject each before fetching. It may disconnect. As a control, it must then fetch a wrapper
announced with correct flags.`)
	for _, blob := range []bool{false, true} {
		conn := s.dialEth75(t)
		if conn == nil {
			return
		}
		f := newFixture75(wrapperOptions75{blob: blob})
		ann := f.announcement()
		ann.Flags |= 0x02
		if err := conn.announce75(ann); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		fetched, err := conn.fetchedWithin75(f.hash, quietPeriod)
		conn.Close()
		if err != nil {
			t.Fatal(err)
		}
		if fetched {
			t.Fatalf("node fetched a wrapper announced with flags %#x", ann.Flags)
		}
	}
	conn := s.dialEth75(t)
	if conn == nil {
		return
	}
	defer conn.Close()
	f := newFixture75(wrapperOptions75{})
	req := conn.announceAndAwaitRequest75(t, f.announcement())
	if !slices.Contains(req.Hashes, f.hash) {
		t.Fatalf("node requested %v, not the correctly announced %v", req.Hashes, f.hash)
	}
}

func (s *Suite) TestMaxSizeAnnouncementFetched(t *utesting.T) {
	t.Log(`This test sends a NewProofWrapperHashes of exactly 6,787 bytes, the largest allowed:
64 entries with three-byte lengths, one a real wrapper. The node must accept it and fetch
from it without disconnecting.`)
	conn := s.dialEth75(t)
	if conn == nil {
		return
	}
	defer conn.Close()
	f := newFixture75(wrapperOptions75{})
	anns := sortedAnnouncements75(maxAnnounced75 - 1)
	for i := range anns {
		anns[i].Length = maxWrapperBytes
		anns[i].Flags = blobFlag75
	}
	anns = append(anns, f.announcement())
	slices.SortFunc(anns, func(a, b wrapperAnnouncement75) int { return bytes.Compare(a.Hash[:], b.Hash[:]) })
	if enc, _ := rlp.EncodeToBytes(anns); len(enc) != maxAnnouncementBytes75 {
		t.Fatalf("announcement has %d bytes, want %d", len(enc), maxAnnouncementBytes75)
	}
	if err := conn.announce75(anns...); err != nil {
		t.Fatal(err)
	}
	req := conn.awaitRequest75(t)
	if !slices.ContainsFunc(anns, func(a wrapperAnnouncement75) bool { return slices.Contains(req.Hashes, a.Hash) }) {
		t.Fatalf("node requested %v, none of them announced", req.Hashes)
	}
	resp := &proofWrappersPacket75{RequestId: req.RequestId}
	if slices.Contains(req.Hashes, f.hash) {
		resp.Wrappers = []servedWrapper75{{Hash: f.hash, Wrapper: f.wrapper}}
	}
	if err := conn.Write(ethProto, proofWrappersMsg, resp); err != nil {
		t.Fatal(err)
	}
	if err := conn.checkAlive75(); err != nil {
		t.Fatalf("node penalized a maximal announcement: %v", err)
	}
}

func (s *Suite) TestRepeatedAggregateFailuresNoPenalty(t *utesting.T) {
	t.Log(`This test serves, one after another on one connection, distinct wrappers sharing an
aggregate that does not verify. Only repeated retained-proof failures may be penalized, so
the node must discard each without disconnecting.`)
	conn := s.dialEth75(t)
	if conn == nil {
		return
	}
	defer conn.Close()
	for i := 0; i < repeatedFailures75; i++ {
		f := newFixture75(wrapperOptions75{corruptProof: true})
		req := conn.announceAndAwaitRequest75(t, f.announcement())
		if err := conn.serveWrappers75(req, func(common.Hash) []byte { return f.wrapper }); err != nil {
			t.Fatalf("after %d failures: %v", i, err)
		}
		if err := conn.checkAlive75(); err != nil {
			t.Fatalf("node penalized aggregate failure %d: %v", i+1, err)
		}
	}
	if err := conn.expectNoDisconnect75(noPenaltyWindow); err != nil {
		t.Fatal(err)
	}
}

func (s *Suite) TestRetainedProofFailureNoPenalty(t *utesting.T) {
	t.Log(`This test serves a wrapper whose aggregate verifies but whose transaction retains a
secp256k1 proof frame signed by the wrong key. A single retained-proof failure must cause
discard without penalty.`)
	s.serveWithoutPenalty75(t, newFixture75(wrapperOptions75{retainedProof: true}))
}

// serveWithoutPenalty75 announces f on a new connection, serves it when requested and checks
// that the node keeps the connection. It returns false if the node does not offer eth/75.
func (s *Suite) serveWithoutPenalty75(t *utesting.T, f *wrapperFixture75) bool {
	conn := s.dialEth75(t)
	if conn == nil {
		return false
	}
	defer conn.Close()
	req := conn.announceAndAwaitRequest75(t, f.announcement())
	if !slices.Contains(req.Hashes, f.hash) {
		t.Fatalf("node requested %v, not the announced %v", req.Hashes, f.hash)
	}
	if err := conn.serveWrappers75(req, func(common.Hash) []byte { return f.wrapper }); err != nil {
		t.Fatal(err)
	}
	if err := conn.expectNoDisconnect75(noPenaltyWindow); err != nil {
		t.Fatalf("wrapper with flags %d: %v", f.flags, err)
	}
	if err := conn.checkAlive75(); err != nil {
		t.Fatalf("wrapper with flags %d: %v", f.flags, err)
	}
	return true
}

// fetchedWithin75 reports whether the node requests hash within window. A disconnection
// counts as no request.
func (c *Conn) fetchedWithin75(hash common.Hash, window time.Duration) (bool, error) {
	for deadline := time.Now().Add(window); ; {
		data, err := c.readEthMsg(getProofWrappersMsg, deadline)
		if err != nil {
			return false, nil
		}
		var req getProofWrappersPacket75
		if err := rlp.DecodeBytes(data, &req); err != nil {
			return false, fmt.Errorf("invalid GetProofWrappers: %v", err)
		}
		if slices.Contains(req.Hashes, hash) {
			return true, nil
		}
	}
}

// expectNoDisconnect75 reads until window passes and fails if the node disconnects meanwhile.
func (c *Conn) expectNoDisconnect75(window time.Duration) error {
	c.SetReadDeadline(time.Now().Add(window))
	for {
		code, data, _, err := c.Conn.Read()
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			return nil
		case err != nil:
			return fmt.Errorf("connection lost: %v", err)
		case code == discMsg:
			return fmt.Errorf("node disconnected: %s", discReason(data))
		case code == pingMsg:
			c.Write(baseProto, pongMsg, []byte{})
		}
	}
}

// dialEth75 connects offering eth/75 above the versions the node may prefer instead, and
// completes the status exchange. It returns nil, logging why, if the node does not
// negotiate eth/75.
func (s *Suite) dialEth75(t *utesting.T) *Conn {
	conn, err := s.dial()
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	conn.caps = append([]p2p.Cap{{Name: "eth", Version: eth75}}, conn.caps...)
	conn.ourHighestProtoVersion = eth75
	if err := conn.handshake(); err != nil {
		conn.Close()
		t.Fatalf("handshake failed: %v", err)
	}
	if conn.negotiatedProtoVersion != eth75 {
		conn.Close()
		t.Logf("node negotiated eth/%d rather than eth/75, skipping", conn.negotiatedProtoVersion)
		return nil
	}
	if _, err := conn.adoptStatus(); err != nil {
		conn.Close()
		t.Fatalf("status exchange failed: %v", err)
	}
	return conn
}

func (f *wrapperFixture75) announcement() wrapperAnnouncement75 {
	return wrapperAnnouncement75{Length: uint64(len(f.wrapper)), Hash: f.hash, DepsHash: f.depsHash, TxsHash: f.txsHash, Flags: f.flags}
}

// compact returns the wrapper with its transaction replaced by [encoding-hash].
func (f *wrapperFixture75) compact(t *utesting.T) []byte {
	var w struct {
		Txs   []rlp.RawValue
		Deps  [][]byte
		Proof []byte
	}
	if err := rlp.DecodeBytes(f.wrapper, &w); err != nil {
		t.Fatalf("invalid fixture: %v", err)
	}
	ref, _ := rlp.EncodeToBytes([]common.Hash{f.encodingHash})
	w.Txs = []rlp.RawValue{ref}
	enc, err := rlp.EncodeToBytes(&w)
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

func (c *Conn) announce75(anns ...wrapperAnnouncement75) error {
	return c.Write(ethProto, newProofWrapperHashesMsg, anns)
}

func (c *Conn) announceAndAwaitRequest75(t *utesting.T, ann wrapperAnnouncement75) *getProofWrappersPacket75 {
	if err := c.announce75(ann); err != nil {
		t.Fatal(err)
	}
	return c.awaitRequest75(t)
}

// awaitRequest75 reads the node's next GetProofWrappers and checks its transport rules.
func (c *Conn) awaitRequest75(t *utesting.T) *getProofWrappersPacket75 {
	data, err := c.readEthMsg(getProofWrappersMsg, time.Now().Add(timeout))
	if err != nil {
		t.Fatalf("node did not request the announced wrapper: %v", err)
	}
	var req getProofWrappersPacket75
	if err := rlp.DecodeBytes(data, &req); err != nil {
		t.Fatalf("invalid GetProofWrappers: %v", err)
	}
	if len(req.Hashes) == 0 || len(req.Hashes) > maxRequested75 || req.Compact > 1 {
		t.Fatalf("GetProofWrappers with %d hashes and compact %d", len(req.Hashes), req.Compact)
	}
	return &req
}

// serveWrappers75 answers a GetProofWrappers request with the item serve gives each
// requested hash, in request order.
func (c *Conn) serveWrappers75(req *getProofWrappersPacket75, serve func(common.Hash) []byte) error {
	resp := &proofWrappersPacket75{RequestId: req.RequestId}
	for _, h := range req.Hashes {
		resp.Wrappers = append(resp.Wrappers, servedWrapper75{Hash: h, Wrapper: serve(h)})
	}
	return c.Write(ethProto, proofWrappersMsg, resp)
}

// checkAlive75 requests an unknown wrapper and expects the empty answer, showing that the
// connection is still open.
func (c *Conn) checkAlive75() error {
	id := randomRequestID()
	if err := c.Write(ethProto, getProofWrappersMsg, &getProofWrappersPacket75{RequestId: id, Compact: 1, Hashes: []common.Hash{randomHash()}}); err != nil {
		return err
	}
	for deadline := time.Now().Add(timeout); ; {
		data, err := c.readEthMsg(proofWrappersMsg, deadline)
		if err != nil {
			return fmt.Errorf("no ProofWrappers response: %v", err)
		}
		var resp proofWrappersPacket75
		if err := rlp.DecodeBytes(data, &resp); err != nil {
			return fmt.Errorf("invalid ProofWrappers: %v", err)
		}
		if resp.RequestId != id {
			continue
		}
		if len(resp.Wrappers) != 0 {
			return fmt.Errorf("node served %d wrappers it never announced", len(resp.Wrappers))
		}
		return nil
	}
}

// expectDisconnect75 waits for the node to close the connection.
func (c *Conn) expectDisconnect75() error {
	c.SetReadDeadline(time.Now().Add(timeout))
	for {
		code, _, _, err := c.Conn.Read()
		switch {
		case err != nil:
			var netErr interface{ Timeout() bool }
			if errors.As(err, &netErr) && netErr.Timeout() {
				return errors.New("node did not disconnect")
			}
			return nil
		case code == discMsg:
			return nil
		case code == pingMsg:
			c.Write(baseProto, pongMsg, []byte{})
		}
	}
}

func sortedAnnouncements75(n int) []wrapperAnnouncement75 {
	anns := make([]wrapperAnnouncement75, n)
	for i := range anns {
		anns[i] = wrapperAnnouncement75{Length: 100, Hash: randomHash(), DepsHash: randomHash(), TxsHash: randomHash()}
	}
	slices.SortFunc(anns, func(a, b wrapperAnnouncement75) int { return bytes.Compare(a.Hash[:], b.Hash[:]) })
	return anns
}

func randomHash() (h common.Hash) {
	rand.Read(h[:])
	return h
}
