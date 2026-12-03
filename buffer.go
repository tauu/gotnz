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
	"strings"
)

// CheckAddress ensures the address is within valid buffer limits.
func (t *Terminal) CheckAddress(addr int) error {
	if addr < 0 || addr >= t.BufferSize {
		return fmt.Errorf("address %d out of bounds (0-%d)", addr, t.BufferSize-1)
	}
	return nil
}

// NextField gets the address and attribute value of the next field.
// It searches PlaneFA starting from (saddr + offset) % BufferSize.
func (t *Terminal) NextField(saddr, eaddr, offset int) (int, byte) {
	if err := t.CheckAddress(saddr); err != nil {
		return -1, 0
	}
	start := (saddr + offset) % t.BufferSize
	if start < 0 {
		start += t.BufferSize
	}

	end := eaddr
	if end < 0 {
		end = start
	}

	// Helper to find the next non-zero byte in PlaneFA
	findIn := func(from, to int) int {
		for i := from; i < to; i++ {
			if t.PlaneFA[i] != 0 {
				return i
			}
		}
		return -1
	}

	if start < end {
		if pos := findIn(start, end); pos != -1 {
			return pos, t.PlaneFA[pos]
		}
	} else {
		// wraps around
		if pos := findIn(start, t.BufferSize); pos != -1 {
			return pos, t.PlaneFA[pos]
		}
		if end > 0 {
			if pos := findIn(0, end); pos != -1 {
				return pos, t.PlaneFA[pos]
			}
		}
	}

	return -1, 0
}

// Field returns the field address and attribute value associated with the input address.
// This searches backwards from address down to 0, then wraps and searches BufferSize down to address.
func (t *Terminal) Field(address int) (int, byte) {
	if err := t.CheckAddress(address); err != nil {
		return -1, 0
	}

	// Search backwards from address to 0
	for i := address; i >= 0; i-- {
		if t.PlaneFA[i] != 0 {
			return i, t.PlaneFA[i]
		}
	}

	// Continue searching from end of buffer to address
	for i := t.BufferSize - 1; i > address; i-- {
		if t.PlaneFA[i] != 0 {
			return i, t.PlaneFA[i]
		}
	}

	return -1, 0
}

// NextData gets the address range (start, end) of the next field data (zero bytes in PlaneFA).
func (t *Terminal) NextData(saddr, eaddr int) (int, int) {
	if err := t.CheckAddress(saddr); err != nil {
		return -1, -1
	}
	end := eaddr
	if end < 0 {
		end = saddr
	}

	findZeroStreak := func(from, limit int) (int, int) {
		start := -1
		for i := from; i < limit; i++ {
			if t.PlaneFA[i] == 0 {
				if start == -1 {
					start = i
				}
			} else {
				if start != -1 {
					return start, i
				}
			}
		}
		if start != -1 {
			return start, limit
		}
		return -1, -1
	}

	if saddr <= end {
		return findZeroStreak(saddr, end)
	}

	// Wraps around
	start, lim := findZeroStreak(saddr, t.BufferSize)
	if start != -1 {
		if lim == t.BufferSize && end > 0 {
			start2, end2 := findZeroStreak(0, end)
			if start2 == 0 {
				return start, end2 // Combined streak
			}
		}
		return start, lim % t.BufferSize
	}

	if end > 0 {
		return findZeroStreak(0, end)
	}

	return -1, -1
}

// IsProtected returns true if the address is within a protected field.
func (t *Terminal) IsProtected(address int) bool {
	faddr, fattr := t.Field(address)
	return (faddr == address) || (fattr&0x20) != 0
}

// IsUnprotected returns true if all fields are unprotected.
func (t *Terminal) IsUnprotected() bool {
	// A terminal might have multiple fields. It is fully unprotected if no field has the protected bit set.
	for i := 0; i < t.BufferSize; i++ {
		if t.PlaneFA[i] != 0 { // It's a field attribute
			if (t.PlaneFA[i] & 0x20) != 0 {
				return false
			}
		}
	}
	return true
}

// Erase erases the buffer, setting everything to 0.
func (t *Terminal) Erase() {
	t.PlaneDC = make([]byte, t.BufferSize)
	t.PlaneFA = make([]byte, t.BufferSize)
	t.PlaneEH = make([]byte, t.BufferSize)
	t.PlaneCS = make([]byte, t.BufferSize)
	t.PlaneFG = make([]byte, t.BufferSize)
	t.PlaneBG = make([]byte, t.BufferSize)
	t.CurAdd = 0
	t.ReplyMode = 0
	t.ReplyCAttrs = nil

	if t.OnErase != nil {
		t.OnErase()
	}
}

var EBCDIC2ASCII = [256]byte{ // Minimal CP037 to ASCII mapping
	' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', // 00-0F
	' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', // 10-1F
	' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', // 20-2F
	' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', // 30-3F
	' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', '[', '.', '<', '(', '+', '!', // 40-4F (40 is space)
	'&', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ']', '$', '*', ')', ';', '^', // 50-5F
	'-', '/', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', '|', ',', '%', '_', '>', '?', // 60-6F
	' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', '`', ':', '#', '@', '\'', '=', '"',// 70-7F
	' ', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', ' ', ' ', ' ', ' ', ' ', ' ', // 80-8F
	' ', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', ' ', ' ', ' ', ' ', ' ', ' ', // 90-9F
	' ', '~', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', ' ', ' ', ' ', ' ', ' ', ' ', // A0-AF
	' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', // B0-BF
	'{', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', ' ', ' ', ' ', ' ', ' ', ' ', // C0-CF
	'}', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', ' ', ' ', ' ', ' ', ' ', ' ', // D0-DF
	'\\', ' ', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', ' ', ' ', ' ', ' ', ' ', ' ',// E0-EF
	'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', ' ', ' ', ' ', ' ', ' ', ' ', // F0-FF
}

// ScreenString returns a string representation of the character buffer.
// If rstrip is true, each row is right-trimmed of spaces and joined with newlines.
func (t *Terminal) ScreenString(rstrip bool) string {
	runes := make([]rune, t.BufferSize)
	
	for i := range t.PlaneDC {
		b := t.PlaneDC[i]
		if b == 0 {
			runes[i] = ' '
		} else {
			r := CP037ToUnicode[b]
			if r < 0x20 || r == 0x7F {
				runes[i] = ' '
			} else {
				runes[i] = r
			}
		}
	}

	if !rstrip {
		return string(runes)
	}

	var lines []string
	for r := 0; r < t.MaxRow; r++ {
		start := r * t.MaxCol
		end := start + t.MaxCol
		row := string(runes[start:end])
		lines = append(lines, strings.TrimRight(row, " "))
	}
	return strings.Join(lines, "\n")
}
