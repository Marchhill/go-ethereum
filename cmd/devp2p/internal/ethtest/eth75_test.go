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
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

// TestEth75ProofVector rebuilds EIP-8437's proof vector, two transactions sharing the claim of
// eip8437Aggregate, and checks its announcements, valid and mutated, against the EIP's.
func TestEth75ProofVector(t *testing.T) {
	const proofSHA256 = "35e91654daaf88696c1ed7714209bb57799bf4c73b77c31ffd64b8f05bc19b0d"
	if sum := sha256.Sum256(eip8437Aggregate); hex.EncodeToString(sum[:]) != proofSHA256 {
		t.Fatalf("aggregate sha256 %x, want %s", sum, proofSHA256)
	}
	var txs [][]byte
	var ids []common.Hash
	for nonce := range uint64(2) {
		body := frameTxBody75{
			ChainID: 82880,
			Nonce:   nonce,
			Frames:  []frame75{strippedLeanSphincsFrame(eip8437Key, eip8437Message)},
			Fees:    []uint64{1, 1},
		}
		txs = append(txs, encodeFrameTx(&body))
		ids = append(ids, txID75(&body))
	}
	for _, tc := range []struct {
		proof []byte
		want  string
	}{
		{eip8437Aggregate, "f8688302441da0d2272fa713e858b55b3d83dafb5b53ae7ea000cb00b0f5f1b9b65163567cbe90a0c7a4da73526dbc2ec8c10e49a698cda5ea52571aff9c688e51b7688bdf62b2d1a003f01bd465923559c0a9215d9d4be24b57bddd091aeaaadf73d33896afd861ed80"},
		{corruptAggregate(eip8437Aggregate), "f8688302441da08abf34db97e6f44a854bffb3f212b703f3695086084a3b9105e29e387d97b10ba0c7a4da73526dbc2ec8c10e49a698cda5ea52571aff9c688e51b7688bdf62b2d1a003f01bd465923559c0a9215d9d4be24b57bddd091aeaaadf73d33896afd861ed80"},
	} {
		enc, err := rlp.EncodeToBytes(buildWrapper75(txs, ids, false, tc.proof).announcement())
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(enc); got != tc.want {
			t.Errorf("announcement %s, want %s", got, tc.want)
		}
	}
}

// TestEth75Fixtures checks the generated wrappers against the encoding and hints the suite
// relies on.
func TestEth75Fixtures(t *testing.T) {
	for _, opts := range []wrapperOptions75{{}, {blob: true}, {corruptProof: true}, {blob: true, corruptProof: true}, {retainedProof: true}} {
		f := newFixture75(opts)
		var w struct {
			Txs   [][]byte
			Deps  [][]byte
			Proof []byte
		}
		if err := rlp.DecodeBytes(f.wrapper, &w); err != nil {
			t.Fatalf("%+v: %v", opts, err)
		}
		if f.hash != crypto.Keccak256Hash(f.wrapper) || len(f.wrapper) > maxWrapperBytes {
			t.Errorf("%+v: wrapper hash or length", opts)
		}
		if len(w.Txs) != 1 || w.Txs[0][0] != frameTxType || f.encodingHash != crypto.Keccak256Hash(w.Txs[0]) {
			t.Fatalf("%+v: not one frame transaction", opts)
		}
		if bytes.Equal(w.Proof, eip8437Aggregate) == opts.corruptProof {
			t.Errorf("%+v: proof corrupted %v", opts, !opts.corruptProof)
		}
		if f.txsHash != crypto.Keccak256Hash(f.txHash[:]) || f.depsHash != crypto.Keccak256Hash(claimDependency(eip8437Key, eip8437Message)) {
			t.Errorf("%+v: hints do not describe the wrapper", opts)
		}
		// A sidecar leaves the tx-id, which hashes the transaction without it.
		if (f.txHash != f.encodingHash) != opts.blob {
			t.Errorf("%+v: tx-id %v, encoding hash %v", opts, f.txHash, f.encodingHash)
		}
		if want := map[bool]uint64{false: 0, true: blobFlag75}[opts.blob]; f.flags != want {
			t.Errorf("%+v: flags %d, want %d", opts, f.flags, want)
		}
		if opts.blob {
			var pooled pooledFrameTx75
			if err := rlp.DecodeBytes(w.Txs[0][1:], &pooled); err != nil {
				t.Fatalf("%+v: %v", opts, err)
			}
			if len(pooled.Blobs) != 0 || len(pooled.CellProofs) != cellsPerExtBlob || pooled.Body.BlobHashes[0] != kzgVersionedHash(pooled.Commitments[0]) {
				t.Errorf("%+v: not an elided pooled form", opts)
			}
		}
	}
	// EIP-8437's largest announcement: 64 entries of the largest length and flags 1.
	anns := make([]wrapperAnnouncement75, maxAnnounced75)
	for i := range anns {
		anns[i] = wrapperAnnouncement75{Length: maxWrapperBytes, Hash: common.BigToHash(common.Big1), Flags: blobFlag75}
	}
	if enc, _ := rlp.EncodeToBytes(anns); len(enc) != maxAnnouncementBytes75 {
		t.Errorf("largest announcement has %d bytes, want %d", len(enc), maxAnnouncementBytes75)
	}
}
