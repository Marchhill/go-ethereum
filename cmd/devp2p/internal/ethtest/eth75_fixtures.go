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
	_ "embed"
	"slices"
	"sync/atomic"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

// eip8437Aggregate is a bare leanVM aggregate, protocol version 1, proving the one
// leanSPHINCS claim (eip8437Key, eip8437Message). It is byte-identical to EIP-8437's proof
// vector; mkeip8437 regenerates it.
//
//go:embed testdata/eip8437/aggregate.bin
var eip8437Aggregate []byte

var (
	eip8437Key     = common.HexToHash("0xa5278d1e026db4947f01d24ac38f50624e85ea55bdb8ae4b7862b4a9ca3ed234")
	eip8437Message = common.HexToHash("0x2453dec7eb14313a1fd3c18511285afa948a98205d3b6e41825540bad86ff88e")

	leanSphincsVerifier = common.HexToAddress("0x00000000000000000000000000000000000081a3")
	secp256k1Verifier   = common.HexToAddress("0x00000000000000000000000000000000000081a1")
	frameSender75       = common.HexToAddress("0xb7705ae4c6f81b66cdb323c65f4e8133690fc099")
)

const (
	frameTxType = 0x06

	frameModeVerify = 1
	frameModeProof  = 4
	// frameApproveAll approves execution and payment.
	frameApproveAll = 3

	leanSphincsProofBytes = 7740
	// leanSphincsProofGas is the least gas that makes a leanSPHINCS proof frame aggregatable:
	// warm verifier access plus verification.
	leanSphincsProofGas = 13300
	secp256k1ProofGas   = 3100
	dependencyScheme    = 0x10

	blobFlag75       = 0x01
	cellsPerExtBlob  = 128
	fixtureChainID75 = 82880
)

// frame75 is an EIP-8141 frame [mode, flags, target, [gas, state-gas], value, data].
type frame75 struct {
	Mode   uint64
	Flags  uint64
	Target []byte
	Gas    []uint64
	Value  uint64
	Data   rlp.RawValue
}

// frameTxBody75 is an EIP-8141 transaction [chain-id, nonce, sender, frames, fees, blob-hashes].
type frameTxBody75 struct {
	ChainID    uint64
	Nonce      uint64
	Sender     common.Address
	Frames     []frame75
	Fees       []uint64
	BlobHashes []common.Hash
}

// pooledFrameTx75 is a blob-carrying transaction in its pooled form with blob data elided.
type pooledFrameTx75 struct {
	Body        frameTxBody75
	Version     uint64
	Blobs       []rlp.RawValue
	Commitments [][]byte
	CellProofs  [][]byte
}

// strippedLeanSphincsFrame is a leanSPHINCS proof frame in aggregate form: its data is
// [key || msg, proof-length], the proof left to an aggregate.
func strippedLeanSphincsFrame(key, msg common.Hash) frame75 {
	data, _ := rlp.EncodeToBytes([]any{append(key.Bytes(), msg.Bytes()...), uint64(leanSphincsProofBytes)})
	return frame75{Mode: frameModeProof, Target: leanSphincsVerifier.Bytes(), Gas: []uint64{leanSphincsProofGas, 0}, Data: data}
}

// badSecp256k1Frame is a secp256k1 proof frame claiming frameSender75 over the signature hash,
// with a signature by another key. Aggregates cannot cover it, so it stays in the wrapper.
func badSecp256k1Frame() frame75 {
	key, _ := crypto.ToECDSA(crypto.Keccak256([]byte("eip-8437 wrong signer")))
	sig, _ := crypto.Sign(crypto.Keccak256([]byte("eip-8437 wrong message")), key)
	proof := append([]byte{sig[64]}, sig[:64]...)
	data := append(common.LeftPadBytes(frameSender75.Bytes(), 32), make([]byte, 32)...)
	enc, _ := rlp.EncodeToBytes(append(data, proof...))
	return frame75{Mode: frameModeProof, Target: secp256k1Verifier.Bytes(), Gas: []uint64{secp256k1ProofGas, 0}, Data: enc}
}

func selfVerifyFrame() frame75 {
	return frame75{Mode: frameModeVerify, Flags: frameApproveAll, Gas: []uint64{1000, 0}, Data: rlp.RawValue{0x80}}
}

// encodeFrameTx returns FRAME_TX_TYPE || rlp(item).
func encodeFrameTx(item any) []byte {
	enc, err := rlp.EncodeToBytes(item)
	if err != nil {
		panic(err)
	}
	return append([]byte{frameTxType}, enc...)
}

// txID75 is the transaction's tx-id: the hash of its aggregate form without a blob sidecar.
func txID75(body *frameTxBody75) common.Hash {
	return crypto.Keccak256Hash(encodeFrameTx(body))
}

// zeroBlobSidecar75 returns the commitment and cell proofs of the zero blob, whose KZG data
// is the point at infinity, with the blob elided.
func zeroBlobSidecar75() (commitment []byte, proofs [][]byte) {
	infinity := make([]byte, 48)
	infinity[0] = 0xc0
	proofs = make([][]byte, cellsPerExtBlob)
	for i := range proofs {
		proofs[i] = infinity
	}
	return infinity, proofs
}

func kzgVersionedHash(commitment []byte) common.Hash {
	h := sha256.Sum256(commitment)
	h[0] = 0x01
	return h
}

// wrapperOptions75 selects how a fixture deviates from a plain wrapper with a valid proof.
type wrapperOptions75 struct {
	blob          bool // the transaction carries one blob
	corruptProof  bool // the aggregate fails verification
	retainedProof bool // the transaction keeps a secp256k1 proof frame whose signature is wrong
}

// wrapperFixture75 is an EIP-8437 wrapper [transactions, deps, recursive-stark] of one frame
// transaction in aggregate form, its leanSPHINCS proof frame stripped and covered by
// eip8437Aggregate. The transaction's frames follow Nethermind's leanSPHINCS fixtures; they
// test transport, not account authorization or execution.
type wrapperFixture75 struct {
	wrapper      []byte
	hash         common.Hash
	txHash       common.Hash // the tx-id of the wrapper's one transaction
	depsHash     common.Hash
	txsHash      common.Hash
	encodingHash common.Hash
	flags        uint64
}

// fixtureNonce75 gives each fixture of a run its own transaction. The node remembers a
// wrapper it discarded or is still fetching, so a wrapper shared across tests would not be
// fetched again.
var fixtureNonce75 atomic.Uint64

func newFixture75(opts wrapperOptions75) *wrapperFixture75 {
	frames := []frame75{strippedLeanSphincsFrame(eip8437Key, eip8437Message)}
	if opts.retainedProof {
		frames = append(frames, badSecp256k1Frame())
	}
	body := frameTxBody75{
		ChainID: fixtureChainID75,
		Nonce:   fixtureNonce75.Add(1),
		Sender:  frameSender75,
		Frames:  append(frames, selfVerifyFrame()),
		Fees:    []uint64{1, 1},
	}
	tx := encodeFrameTx(&body)
	if opts.blob {
		commitment, proofs := zeroBlobSidecar75()
		body.BlobHashes = []common.Hash{kzgVersionedHash(commitment)}
		tx = encodeFrameTx(&pooledFrameTx75{Body: body, Version: 1, Commitments: [][]byte{commitment}, CellProofs: proofs})
	}
	proof := eip8437Aggregate
	if opts.corruptProof {
		proof = corruptAggregate(proof)
	}
	return buildWrapper75([][]byte{tx}, []common.Hash{txID75(&body)}, opts.blob, proof)
}

// corruptAggregate applies EIP-8437's proof-vector mutation: the middle byte xor 1.
func corruptAggregate(proof []byte) []byte {
	bad := bytes.Clone(proof)
	bad[len(bad)/2] ^= 1
	return bad
}

// claimDependency is the EIP-8288 dependency (scheme, msg, key) of a leanSPHINCS claim.
func claimDependency(key, msg common.Hash) []byte {
	dep := common.LeftPadBytes([]byte{dependencyScheme}, 32)
	return append(append(dep, msg.Bytes()...), key.Bytes()...)
}

// buildWrapper75 wraps txs, whose tx-ids are ids, with the one dependency every fixture
// transaction claims.
func buildWrapper75(txs [][]byte, ids []common.Hash, blob bool, proof []byte) *wrapperFixture75 {
	order := make([]int, len(txs))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int { return bytes.Compare(ids[a][:], ids[b][:]) })
	w := struct {
		Txs   [][]byte
		Deps  [][]byte
		Proof []byte
	}{Deps: [][]byte{claimDependency(eip8437Key, eip8437Message)}, Proof: proof}
	var idBytes []byte
	for _, i := range order {
		w.Txs = append(w.Txs, txs[i])
		idBytes = append(idBytes, ids[i][:]...)
	}
	enc, err := rlp.EncodeToBytes(&w)
	if err != nil {
		panic(err)
	}
	f := &wrapperFixture75{
		wrapper:      enc,
		hash:         crypto.Keccak256Hash(enc),
		txHash:       ids[order[0]],
		depsHash:     crypto.Keccak256Hash(w.Deps...),
		txsHash:      crypto.Keccak256Hash(idBytes),
		encodingHash: crypto.Keccak256Hash(w.Txs[0]),
	}
	if blob {
		f.flags = blobFlag75
	}
	return f
}
