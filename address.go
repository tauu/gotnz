// Copyright 2021, 2025 IBM Inc. All Rights Reserved.
// Copyright 2026 Georg Wechslberger
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0
//
// This file is a modified Go port of IBM tnz (https://github.com/IBM/tnz).

package tnz

import (
	"fmt"
)

// Bit6 translates 6-bit control characters to printable characters.
func Bit6(controlInt int) byte {
	controlInt &= 0x3f // x3f - zero bits 0,1
	cc11 := controlInt | 192 // input with bits 0,1 = 11

	if controlInt == 48 {
		return byte(cc11) // 11 0000 -> xF0
	}

	cc01 := controlInt | 64 // input with bits 0,1 = 01

	if controlInt == 33 {
		return byte(cc01) // 10 0001 -> x61
	}

	if (controlInt&0x0f) > 0 && (controlInt&0x0f) < 10 {
		return byte(cc11) // aa aaaa -> 11aa aaaa
	}

	return byte(cc01) // aa aaaa -> 01aa aaaa
}

// Address returns an integer buffer address for the input encoded byte string address.
func (t *Terminal) Address(addressBytes []byte) (int, error) {
	if len(addressBytes) != 2 {
		return 0, fmt.Errorf("input addressBytes must be 2 bytes")
	}

	if !t.Addr16Bit && (addressBytes[0]&0x40) != 0 {
		high6Bits := int(addressBytes[0] & 0x3f)
		low6Bits := int(addressBytes[1] & 0x3f)
		return high6Bits*64 + low6Bits, nil
	}

	if !t.Addr16Bit && (addressBytes[0]&0x80) != 0 {
		return 0, fmt.Errorf("reserved address mode")
	}

	addr := (int(addressBytes[0]) << 8) | int(addressBytes[1])

	if t.Addr16Bit && addr > t.BufferSize {
		t.Addr16Bit = false
		addr, err := t.Address(addressBytes)
		t.Addr16Bit = true
		return addr, err
	}

	return addr, nil
}

// AddressBytes returns an encoded byte string for the input integer buffer address.
func (t *Terminal) AddressBytes(address int) []byte {
	value := address
	if !t.Addr16Bit && t.BufferSize <= 4095 {
		high6Bits := address / 64
		low6Bits := address % 64
		value = int(Bit6(low6Bits)) + 256*int(Bit6(high6Bits))
	}

	return []byte{byte(value >> 8), byte(value & 0xff)}
}
