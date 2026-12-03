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
	"golang.org/x/text/encoding/charmap"
)

// This file contains screen rendering support:
// - EBCDIC-to-Unicode translation via golang.org/x/text/encoding/charmap
// - 3270 color attribute to ANSI color mapping
// - Extended highlighting constants and helpers
// - Selector pen / detectable attribute support
// - Field attribute helpers and iterators

// ── EBCDIC ↔ Unicode Tables (backed by x/text/encoding/charmap) ──────

// CP037ToUnicode maps every CP037 EBCDIC byte to its Unicode rune.
// Populated from charmap.CodePage037 at init time.
var CP037ToUnicode [256]rune

// ASCIIToCP037 maps printable ASCII characters to their CP037 EBCDIC byte values.
// Populated from charmap.CodePage037 at init time.
var ASCIIToCP037 [128]byte

func init() {
	// Build tables from the authoritative charmap.CodePage037
	for i := 0; i < 256; i++ {
		CP037ToUnicode[i] = charmap.CodePage037.DecodeByte(byte(i))
	}
	for i := 0; i < 128; i++ {
		if b, ok := charmap.CodePage037.EncodeRune(rune(i)); ok {
			ASCIIToCP037[i] = b
		}
	}
}

// ── 3270 Color Values ────────────────────────────────────────────────

// Color3270 represents the 3270 extended attribute color values.
type Color3270 byte

const (
	Color3270Default   Color3270 = 0x00
	Color3270Blue      Color3270 = 0xF1
	Color3270Red       Color3270 = 0xF2
	Color3270Pink      Color3270 = 0xF3
	Color3270Green     Color3270 = 0xF4
	Color3270Turquoise Color3270 = 0xF5
	Color3270Yellow    Color3270 = 0xF6
	Color3270White     Color3270 = 0xF7
)

// ANSIColor represents standard ANSI/XTerm color codes.
type ANSIColor int

const (
	ANSIBlack   ANSIColor = 0
	ANSIRed     ANSIColor = 1
	ANSIGreen   ANSIColor = 2
	ANSIYellow  ANSIColor = 3
	ANSIBlue    ANSIColor = 4
	ANSIMagenta ANSIColor = 5
	ANSICyan    ANSIColor = 6
	ANSIWhite   ANSIColor = 7
)

// Color3270ToANSI maps a 3270 color attribute value to an ANSI color.
// Returns the ANSI color code and whether the value was valid.
func Color3270ToANSI(c byte) (ANSIColor, bool) {
	switch Color3270(c) {
	case Color3270Default:
		return ANSIGreen, true // Default 3270 color is green
	case Color3270Blue:
		return ANSIBlue, true
	case Color3270Red:
		return ANSIRed, true
	case Color3270Pink:
		return ANSIMagenta, true
	case Color3270Green:
		return ANSIGreen, true
	case Color3270Turquoise:
		return ANSICyan, true
	case Color3270Yellow:
		return ANSIYellow, true
	case Color3270White:
		return ANSIWhite, true
	default:
		return ANSIGreen, false
	}
}

// FieldAttrToColor derives the display color from a 3270 field attribute byte.
// Standard 3270 attribute-based colors:
//   - Normal unprotected:   Green
//   - Intensified unprotected: Red
//   - Normal protected:     Blue
//   - Intensified protected: White
func FieldAttrToColor(fa byte) ANSIColor {
	protected := (fa & 0x20) != 0
	intensified := (fa & 0x08) != 0

	switch {
	case !protected && !intensified:
		return ANSIGreen
	case !protected && intensified:
		return ANSIRed
	case protected && !intensified:
		return ANSIBlue
	case protected && intensified:
		return ANSIWhite
	}
	return ANSIGreen
}

// ── Extended Highlighting ────────────────────────────────────────────

// Highlight3270 represents the 3270 extended highlighting attribute values.
type Highlight3270 byte

const (
	HighlightDefault    Highlight3270 = 0x00
	HighlightNormal     Highlight3270 = 0xF0
	HighlightBlink      Highlight3270 = 0xF1
	HighlightReverse    Highlight3270 = 0xF2
	HighlightUnderscore Highlight3270 = 0xF4
	HighlightIntensify  Highlight3270 = 0xF8
)

// HighlightName returns a human-readable name for a highlight value.
func HighlightName(eh byte) string {
	switch Highlight3270(eh) {
	case HighlightDefault, HighlightNormal:
		return "normal"
	case HighlightBlink:
		return "blink"
	case HighlightReverse:
		return "reverse"
	case HighlightUnderscore:
		return "underscore"
	case HighlightIntensify:
		return "intensify"
	default:
		return "unknown"
	}
}

// ── Selector Pen / Light Pen ─────────────────────────────────────────

// IsDetectableAttr returns true if the field attribute indicates a
// selector-pen (light pen) detectable field.
// A field is detectable if the attribute has the detect bit set (bit 2 of
// the second nibble in the standard 3270 field attribute encoding).
func IsDetectableAttr(fa byte) bool {
	// In 3270 field attributes, bits 4-5 encode the display type:
	// 00 = normal/non-display
	// 01 = display/detectable (intensified detectable pen)
	// 10 = intensified
	// 11 = non-display
	// The detectable bit is (fa & 0x0C) == 0x04
	return (fa & 0x0C) == 0x04
}

// IsProtectedAttr returns true if the field attribute indicates a protected field.
func IsProtectedAttr(fa byte) bool {
	return (fa & 0x20) != 0
}

// IsDisplayableAttr returns true if the field attribute is for a displayable field.
func IsDisplayableAttr(fa byte) bool {
	// Non-display is when bits 2-3 = 11 (0x0C)
	return (fa & 0x0C) != 0x0C
}

// IsIntensifiedAttr returns true if the field attribute is intensified.
func IsIntensifiedAttr(fa byte) bool {
	return (fa & 0x0C) == 0x08
}

// IsModifiedAttr returns true if the field attribute has the MDT bit set.
func IsModifiedAttr(fa byte) bool {
	return (fa & 0x01) != 0
}

// IsNormalAttr returns true if the field attribute is normal (not intensified, not non-display).
func IsNormalAttr(fa byte) bool {
	return (fa & 0x0C) == 0x00
}

// IsNumericAttr returns true if the field attribute is for a numeric-only field.
func IsNumericAttr(fa byte) bool {
	return (fa & 0x10) != 0
}

// FavRepr returns a human-readable string representation of a field attribute value.
func FavRepr(fav byte) string {
	result := ""
	if IsProtectedAttr(fav) {
		result += "PROTECTED "
	} else {
		result += "UNPROTECTED "
	}
	if IsNumericAttr(fav) {
		result += "NUMERIC "
	}
	if IsIntensifiedAttr(fav) {
		result += "INTENSIFIED "
	} else if !IsDisplayableAttr(fav) {
		result += "NON-DISPLAY "
	} else if IsDetectableAttr(fav) {
		result += "DETECTABLE "
	} else {
		result += "NORMAL "
	}
	if IsModifiedAttr(fav) {
		result += "MDT"
	}
	return result
}

// ── Field/Character Iterators ────────────────────────────────────────

// FieldInfo represents a field in the 3270 buffer.
type FieldInfo struct {
	Address   int
	Attribute byte
}

// Fields returns all fields in the buffer as (address, attribute) pairs.
func (t *Terminal) Fields() []FieldInfo {
	var fields []FieldInfo
	for i := 0; i < t.BufferSize; i++ {
		if t.PlaneFA[i] != 0 {
			fields = append(fields, FieldInfo{Address: i, Attribute: t.PlaneFA[i]})
		}
	}
	return fields
}

// CharAddrRange represents a contiguous range of character data.
type CharAddrRange struct {
	Start int
	End   int
}

// CharAddrs returns all character data address ranges (areas between field attributes).
func (t *Terminal) CharAddrs() []CharAddrRange {
	var ranges []CharAddrRange
	fields := t.Fields()
	if len(fields) == 0 {
		// No fields, entire buffer is character data
		return []CharAddrRange{{Start: 0, End: t.BufferSize}}
	}

	for i, f := range fields {
		start := (f.Address + 1) % t.BufferSize
		var end int
		if i+1 < len(fields) {
			end = fields[i+1].Address
		} else {
			end = fields[0].Address
		}
		if start != end {
			ranges = append(ranges, CharAddrRange{Start: start, End: end})
		}
	}
	return ranges
}

// SelectorPen simulates a selector-pen (light-pen) action at the given address.
// Toggles the MDT (modified data tag) of the field if it is detectable,
// then sends an AID.
// SelectorPen activates a light-pen / selector-pen action at the given buffer address.
// Ported from IBM tnz's selector_pen() (PR #297).
//
// For selection fields (designator '?' or '>'), it toggles the designator in place,
// updates MDT (on for '?' -> '>', off for '>' -> '?'), preserves CurAdd, and does not send an AID.
// For attention fields (designator ' ', '\x00', or '&'), it moves CurAdd to address and sends
// ENTER (0x7D) for '&' or Selector Pen AID (0x7E) for ' ' / '\x00'.
func (t *Terminal) SelectorPen(address int) error {
	if err := t.CheckAddress(address); err != nil {
		return err
	}

	faddr, fattr := t.Field(address)
	if faddr == -1 || faddr == address || !IsDetectableAttr(fattr) {
		return nil
	}

	saddr := (faddr + 1) % t.BufferSize
	var designator rune
	if t.PlaneDC[saddr] == 0 {
		designator = 0
	} else {
		designator = t.activeCodePage().DecodeByte(t.PlaneDC[saddr])
	}

	switch designator {
	case '?', '>':
		// Selection field: toggle '?' <-> '>' without sending an AID.
		newDesignator := '>'
		if designator == '>' {
			newDesignator = '?'
		}
		if b, ok := t.activeCodePage().EncodeRune(newDesignator); ok {
			t.PlaneDC[saddr] = b
			if designator == '>' {
				t.PlaneFA[faddr] = Bit6(int(fattr &^ 1)) // turn off MDT
			} else {
				t.PlaneFA[faddr] = Bit6(int(fattr | 1)) // turn on MDT
			}
		}
		return nil

	case ' ', 0, '&':
		// Attention field: move cursor to address and send ENTER ('&') or Selector Pen AID.
		aid := byte(0x7E)
		if designator == '&' {
			aid = 0x7D
		}
		t.CurAdd = address
		return t.KeyAid(aid)

	default:
		return nil
	}
}

// ── Screen Rendering with Colors ─────────────────────────────────────

// ScreenCell represents a single character position on the 3270 screen
// with its visual attributes resolved for rendering.
type ScreenCell struct {
	Char      rune
	FG        ANSIColor
	BG        ANSIColor
	Highlight Highlight3270
	IsField   bool // True if this position is a field attribute (not renderable)
	Protected bool
}

// GetScreenCells returns the full screen as a slice of ScreenCells with
// all color and highlight attributes resolved for rendering.
func (t *Terminal) GetScreenCells() []ScreenCell {
	cells := make([]ScreenCell, t.BufferSize)

	// Track current field attribute for color derivation
	var currentFA byte
	var currentFGOverride byte
	var currentBGOverride byte
	var currentEHOverride byte

	// Find the first field attribute (scan backwards from end)
	for i := t.BufferSize - 1; i >= 0; i-- {
		if t.PlaneFA[i] != 0 {
			currentFA = t.PlaneFA[i]
			break
		}
	}

	for i := 0; i < t.BufferSize; i++ {
		cell := &cells[i]

		// Check if this is a field attribute position
		if t.PlaneFA[i] != 0 {
			currentFA = t.PlaneFA[i]
			currentFGOverride = 0
			currentBGOverride = 0
			currentEHOverride = 0
			cell.IsField = true
			cell.Char = ' '
			cell.FG = FieldAttrToColor(currentFA)
			cell.BG = ANSIBlack
			cell.Protected = (currentFA & 0x20) != 0
			continue
		}

		cell.Protected = (currentFA & 0x20) != 0

		// Extended foreground color
		fg := t.PlaneFG[i]
		if fg == 0 {
			fg = currentFGOverride
		} else {
			currentFGOverride = fg
		}

		// Extended background color
		bg := t.PlaneBG[i]
		if bg == 0 {
			bg = currentBGOverride
		} else {
			currentBGOverride = bg
		}

		// Extended highlighting
		eh := t.PlaneEH[i]
		if eh == 0 {
			eh = currentEHOverride
		} else {
			currentEHOverride = eh
		}

		// Resolve foreground color
		if fg != 0 {
			ansi, ok := Color3270ToANSI(fg)
			if ok {
				cell.FG = ansi
			} else {
				cell.FG = FieldAttrToColor(currentFA)
			}
		} else {
			cell.FG = FieldAttrToColor(currentFA)
		}

		// Resolve background color
		if bg != 0 {
			ansi, ok := Color3270ToANSI(bg)
			if ok {
				cell.BG = ansi
			}
		}

		// Resolve highlight
		cell.Highlight = Highlight3270(eh)

		// Resolve character using full CP037 table
		dc := t.PlaneDC[i]
		if dc == 0 {
			cell.Char = ' '
		} else {
			cell.Char = CP037ToUnicode[dc]
			// Replace control characters with space
			if cell.Char < 0x20 || cell.Char == 0x7F {
				cell.Char = ' '
			}
		}
	}

	return cells
}
