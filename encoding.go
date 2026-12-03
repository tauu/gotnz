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

	"golang.org/x/text/encoding/charmap"
)

// CodePage wraps a charmap.Charmap from golang.org/x/text/encoding/charmap
// for use as the terminal's EBCDIC encoding.
type CodePage struct {
	Name    string
	Number  int
	Charmap *charmap.Charmap
}

// Encode converts a Unicode string to EBCDIC bytes using this code page.
// Returns the encoded bytes and the number of Unicode runes successfully encoded.
// Stops at the first unencodable character.
func (cp *CodePage) Encode(text string) ([]byte, int) {
	var result []byte
	consumed := 0
	for _, r := range text {
		b, ok := cp.Charmap.EncodeRune(r)
		if !ok {
			break
		}
		result = append(result, b)
		consumed++
	}
	return result, consumed
}

// Decode converts EBCDIC bytes to a Unicode string using this code page.
func (cp *CodePage) Decode(data []byte) string {
	runes := make([]rune, len(data))
	for i, b := range data {
		r := cp.Charmap.DecodeByte(b)
		if r < 0x20 || r == 0x7F {
			runes[i] = ' '
		} else {
			runes[i] = r
		}
	}
	return string(runes)
}

// DecodeByte decodes a single EBCDIC byte to a Unicode rune.
func (cp *CodePage) DecodeByte(b byte) rune {
	return cp.Charmap.DecodeByte(b)
}

// EncodeRune encodes a single Unicode rune to an EBCDIC byte.
func (cp *CodePage) EncodeRune(r rune) (byte, bool) {
	return cp.Charmap.EncodeRune(r)
}

// ── Predefined Code Pages ────────────────────────────────────────────

var (
	// CP037 is the IBM Code Page 037 (US/Canada EBCDIC).
	CP037 = &CodePage{Name: "cp037", Number: 37, Charmap: charmap.CodePage037}
	// CP1047 is the IBM Code Page 1047 (EBCDIC Latin 1/Open Systems).
	CP1047 = &CodePage{Name: "cp1047", Number: 1047, Charmap: charmap.CodePage1047}
	// CP1140 is the IBM Code Page 1140 (variant of 037 with Euro sign).
	CP1140 = &CodePage{Name: "cp1140", Number: 1140, Charmap: charmap.CodePage1140}
)

// codePages maps names to predefined code pages.
var codePages = map[string]*CodePage{
	"cp037":  CP037,
	"cp1047": CP1047,
	"cp1140": CP1140,
}

// RegisterCodePage adds a code page to the registry.
func RegisterCodePage(cp *CodePage) {
	codePages[cp.Name] = cp
}

// GetCodePage looks up a code page by name.
func GetCodePage(name string) (*CodePage, error) {
	cp, ok := codePages[name]
	if !ok {
		return nil, fmt.Errorf("unknown code page: %s", name)
	}
	return cp, nil
}

// ── Terminal Encoding Configuration ──────────────────────────────────

// SetEncoding sets the active code page for the terminal.
// Supported values: "cp037", "cp1047", "cp1140".
func (t *Terminal) SetEncoding(name string) error {
	cp, err := GetCodePage(name)
	if err != nil {
		return err
	}
	t.Encoding_ = cp
	t.logger().Debug("encoding set", "name", cp.Name, "codepage", cp.Number)
	return nil
}

// GetEncoding returns the name of the active code page.
func (t *Terminal) GetEncoding() string {
	if t.Encoding_ == nil {
		return "cp037"
	}
	return t.Encoding_.Name
}

// activeCodePage returns the currently active code page, defaulting to CP037.
func (t *Terminal) activeCodePage() *CodePage {
	if t.Encoding_ != nil {
		return t.Encoding_
	}
	return CP037
}

// ── Codec-Aware Input/Output ─────────────────────────────────────────

// EncodeText converts a Unicode string to EBCDIC using the terminal's
// active code page. Returns the EBCDIC bytes and the number of runes consumed.
func (t *Terminal) EncodeText(text string) ([]byte, int) {
	return t.activeCodePage().Encode(text)
}

// DecodeBytes converts EBCDIC bytes to Unicode using the terminal's active code page.
func (t *Terminal) DecodeBytes(data []byte) string {
	return t.activeCodePage().Decode(data)
}

// KeyBytes writes pre-encoded EBCDIC bytes directly to the buffer at the cursor,
// respecting field boundaries, charset tagging, and MDT. This is the Go equivalent
// of Python's __key_bytes.
// codecIndex is the charset identifier (0x00 for primary, 0xF1 for graphic).
func (t *Terminal) KeyBytes(data []byte, codecIndex byte) int {
	if t.PWait || t.SystemLockWait {
		return 0
	}

	charsKeyed := 0
	for len(data) > 0 {
		ca1 := t.CurAdd

		// If on field attribute, try to advance to next field
		if t.PlaneFA[ca1] != 0 {
			next := t.NextUnprotectedField(ca1)
			if next == -1 {
				return charsKeyed
			}
			t.CurAdd = next
			ca1 = next
		}

		// Reject if protected
		fa1, fattr := t.Field(ca1)
		if (fattr & 0x20) != 0 {
			return charsKeyed
		}

		// Find field end
		var fa2 int
		if fa1 < 0 {
			fa2 = ca1
		} else {
			nf, _ := t.NextField(ca1, -1, 0)
			if nf < 0 {
				fa2 = ca1
			} else {
				fa2 = nf
			}
		}

		// Calculate available length in this field
		var fieldLen int
		if ca1 < fa2 {
			fieldLen = fa2 - ca1
		} else {
			fieldLen = t.BufferSize + fa2 - ca1
		}

		usedLen := fieldLen
		if usedLen > len(data) {
			usedLen = len(data)
		}

		// Write the EBCDIC bytes to buffer planes
		for j := 0; j < usedLen; j++ {
			idx := (ca1 + j) % t.BufferSize
			t.PlaneDC[idx] = data[j]
			t.PlaneEH[idx] = 0
			t.PlaneCS[idx] = codecIndex
			t.PlaneFG[idx] = 0
			t.PlaneBG[idx] = 0
		}

		// Set MDT
		if fa1 >= 0 {
			t.PlaneFA[fa1] = Bit6(int(fattr | 1))
		}

		t.CurAdd = (ca1 + usedLen) % t.BufferSize
		charsKeyed += usedLen
		data = data[usedLen:]

		// If we reached the field end, stop
		if t.CurAdd == fa2 {
			return charsKeyed
		}

		// If on a field attribute after writing, advance
		if t.PlaneFA[t.CurAdd] != 0 {
			fa := t.PlaneFA[t.CurAdd]
			if (fa & 0x10) == 0 { // alphanumeric field
				t.CurAdd = (t.CurAdd + 1) % t.BufferSize
			} else {
				t.KeyTab()
			}
		}
	}
	return charsKeyed
}
