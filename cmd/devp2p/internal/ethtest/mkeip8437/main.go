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

// Command mkeip8437 writes testdata/eip8437/aggregate.bin, the leanVM aggregate the eth/75
// suite carries in its wrappers. It proves one leanSPHINCS claim with the key and message of
// EIP-8437's proof vector, so the proof is byte-identical to that vector's.
//
// It lives in its own module so that go-ethereum does not depend on the leanVM bindings,
// which need cgo. From this directory:
//
//	go run . ../testdata/eip8437/aggregate.bin
package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"log"
	"os"

	"golang.org/x/crypto/sha3"
	leanpq "leanvm.org/go"
)

// protocolVersion is the leanVM aggregation protocol EIP-8437 pins.
const protocolVersion = 1

func keccak(s string) (h [32]byte) {
	d := sha3.NewLegacyKeccak256()
	d.Write([]byte(s))
	d.Sum(h[:0])
	return h
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: mkeip8437 <output file>")
	}
	if v := leanpq.ProtocolVersion(); v != protocolVersion {
		log.Fatalf("bindings implement protocol version %d, want %d", v, protocolVersion)
	}
	key, err := leanpq.SphincsSecretKeyFromSeed(keccak("eip-8437 proof vector key"))
	if err != nil {
		log.Fatal(err)
	}
	defer key.Close()
	pub, err := key.PublicKey()
	if err != nil {
		log.Fatal(err)
	}
	msg := keccak("eip-8437 proof vector message")
	sig, err := key.Sign(msg)
	if err != nil {
		log.Fatal(err)
	}
	agg, err := leanpq.AggregateSignatures(nil, nil, []leanpq.SphincsSignedMessage{{PublicKey: pub, Message: msg, Signature: sig}})
	if err != nil {
		log.Fatal(err)
	}
	defer agg.Close()
	proof, err := agg.Bytes()
	if err != nil {
		log.Fatal(err)
	}
	claims := []leanpq.Claim{{PublicKey: pub, Message: msg}}
	verified, err := leanpq.AggregateFromBytes(proof, nil, claims)
	if err != nil {
		log.Fatalf("proof does not verify: %v", err)
	}
	verified.Close()
	// The suite's invalid proof is EIP-8437's mutation: the middle byte xor 1.
	bad := bytes.Clone(proof)
	bad[len(bad)/2] ^= 1
	if rejected, err := leanpq.AggregateFromBytes(bad, nil, claims); err == nil {
		rejected.Close()
		log.Fatal("mutated proof verifies")
	}
	if err := os.WriteFile(os.Args[1], proof, 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("key     %x\nmessage %x\nproof   %d bytes, sha256 %x\n", pub, msg, len(proof), sha256.Sum256(proof))
}
