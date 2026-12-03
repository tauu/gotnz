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

// KeyAid sends an AID key to the host.
// Returns ErrKeyboardLocked if the keyboard is currently locked.
func (t *Terminal) KeyAid(aid byte) error {
	if t.IsKeyboardLocked() {
		return ErrKeyboardLocked
	}

	// Lock the keyboard after sending an AID (host needs to restore it)
	t.KeyboardLocked = true
	t.SystemLockWait = true
	t.ReadState = ReadStateRetryEnter

	// Use Send3270Data which handles TN3270E headers
	data := t.GenerateReadBuffer(aid)
	t.Send3270Data(data)
	return nil
}

// Enter sends the ENTER AID (0x7d).
func (t *Terminal) Enter(text string) error {
	if text != "" {
		if err := t.KeyDataValidated(text); err != nil {
			return err
		}
	}
	return t.KeyAid(0x7D)
}

// Clear sends the CLEAR AID (0x6d).
func (t *Terminal) Clear() error {
	t.Erase()
	return t.KeyAid(0x6D)
}

// PA sends a Program Attention (PA) key (1, 2, or 3).
func (t *Terminal) PA(num int) error {
	switch num {
	case 1:
		return t.KeyAid(0x6C)
	case 2:
		return t.KeyAid(0x6E)
	case 3:
		return t.KeyAid(0x6B)
	default:
		return fmt.Errorf("invalid PA key: %d", num)
	}
}

// PF sends a Program Function (PF) key (1-24).
func (t *Terminal) PF(num int) error {
	opts := []byte{
		0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, // 1-6
		0xF7, 0xF8, 0xF9, 0x7A, 0x7B, 0x7C, // 7-12
		0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, // 13-18
		0xC7, 0xC8, 0xC9, 0x4A, 0x4B, 0x4C, // 19-24
	}
	if num < 1 || num > len(opts) {
		return fmt.Errorf("invalid PF key: %d", num)
	}
	return t.KeyAid(opts[num-1])
}

// Attn sends the ATTN signal.
func (t *Terminal) Attn() error {
	if t.TN3270EActive {
		return t.SendCommand([]byte{IAC, 244}) // IP (Interrupt Process)
	}
	return t.SendCommand([]byte{IAC, 243}) // BRK (Break)
}

// KeyData simulates user typing at the current cursor position.
// Converts the Unicode string to its EBCDIC representation based on the
// terminal's active code page, then writes it to the buffer via KeyBytes.
// Does NOT check keyboard lock — use KeyDataValidated for lock-aware input.
func (t *Terminal) KeyData(text string) {
	ebcBytes, _ := t.EncodeText(text)
	t.KeyBytes(ebcBytes, 0x00)
}

// KeyDataValidated simulates user typing with keyboard lock and field validation.
// Returns ErrKeyboardLocked if keyboard is locked.
// Skips characters that cannot be placed (protected/full fields).
func (t *Terminal) KeyDataValidated(text string) error {
	if t.IsKeyboardLocked() {
		return ErrKeyboardLocked
	}

	for i := 0; i < len(text); i++ {
		char := text[i]

		// Check if current position is a field attribute
		if t.PlaneFA[t.CurAdd] != 0 {
			// Move to next unprotected field
			nextAddr := t.NextUnprotectedField(t.CurAdd)
			if nextAddr == -1 {
				break
			}
			t.CurAdd = nextAddr
		}

		if t.IsProtected(t.CurAdd) {
			nextAddr := t.NextUnprotectedField(t.CurAdd)
			if nextAddr == -1 {
				break
			}
			t.CurAdd = nextAddr
			i-- // Retry this character
			continue
		}

		// Check for numeric-only fields (field attribute bit 4)
		faddr, fattr := t.Field(t.CurAdd)
		if faddr != -1 && (fattr&0x10) != 0 {
			// Numeric-only field: only accept digits 0-9, period, minus
			if !isNumericChar(char) {
				continue // Skip non-numeric characters
			}
		}

		t.PlaneDC[t.CurAdd] = char

		// Set MDT
		if faddr != -1 {
			t.PlaneFA[faddr] = Bit6(int(fattr | 1))
		}

		t.CurAdd = (t.CurAdd + 1) % t.BufferSize
	}
	return nil
}

// isNumericChar returns true if char is valid for a numeric-only field.
func isNumericChar(c byte) bool {
	return (c >= '0' && c <= '9') || c == '.' || c == '-' || c == ' '
}

// NextUnprotectedField finds the next unprotected field position after addr.
// Returns -1 if no unprotected field is found.
func (t *Terminal) NextUnprotectedField(addr int) int {
	for i := 1; i < t.BufferSize; i++ {
		pos := (addr + i) % t.BufferSize
		// If this is a field attribute
		if t.PlaneFA[pos] != 0 {
			fa := t.PlaneFA[pos]
			if (fa & 0x20) == 0 { // Not protected
				// First position after the field attribute
				return (pos + 1) % t.BufferSize
			}
		}
	}
	return -1
}

// Cursor movement
func (t *Terminal) SetCursorPosition(row, col int) {
	addr := row*t.MaxCol + col
	if addr >= 0 && addr < t.BufferSize {
		t.CurAdd = addr
	}
}

// KeyCursorUp moves the cursor up one row.
func (t *Terminal) KeyCursorUp() {
	t.CurAdd = (t.CurAdd - t.MaxCol + t.BufferSize) % t.BufferSize
}

// KeyCursorDown moves the cursor down one row.
func (t *Terminal) KeyCursorDown() {
	t.CurAdd = (t.CurAdd + t.MaxCol) % t.BufferSize
}

// KeyCursorLeft moves the cursor left one position.
func (t *Terminal) KeyCursorLeft() {
	t.CurAdd = (t.CurAdd - 1 + t.BufferSize) % t.BufferSize
}

// KeyCursorRight moves the cursor right one position.
func (t *Terminal) KeyCursorRight() {
	t.CurAdd = (t.CurAdd + 1) % t.BufferSize
}

// KeyTab moves the cursor to the next unprotected field.
func (t *Terminal) KeyTab() {
	t.CurAdd = t.tab(t.CurAdd)
}

// tab finds the next unprotected field position from addr.
// This is the internal __tab from Python.
func (t *Terminal) tab(addr int) int {
	faddr, _ := t.Field(addr)
	if faddr == -1 {
		// No fields, stay at addr
		return addr
	}

	// Start searching from the field attribute at or after addr
	startFA := faddr
	pos := (faddr + 1) % t.BufferSize

	for {
		// Find next field
		nf, nfa := t.NextField(pos, -1, 0)
		if nf == -1 {
			return 0
		}

		// If unprotected, move to first position after field attribute
		if (nfa & 0x20) == 0 {
			target := (nf + 1) % t.BufferSize
			return target
		}

		pos = (nf + 1) % t.BufferSize
		if nf == startFA {
			return 0 // Wrapped around, no unprotected field
		}
	}
}

// KeyBacktab moves the cursor to the previous unprotected field.
func (t *Terminal) KeyBacktab() {
	addr := t.CurAdd
	faddr, fav := t.Field(addr)
	if faddr == -1 {
		t.CurAdd = 0
		return
	}

	addrm1 := (addr - 1 + t.BufferSize) % t.BufferSize
	if faddr == addr || faddr == addrm1 {
		addr = (faddr - 1 + t.BufferSize) % t.BufferSize
		faddr, fav = t.Field(addr)
	}

	fa1 := faddr
	for {
		if (fav & 0x20) == 0 { // unprotected
			target := (faddr + 1) % t.BufferSize
			if t.PlaneFA[target] == 0 {
				t.CurAdd = target
				return
			}
		}

		faddr = (faddr - 1 + t.BufferSize) % t.BufferSize
		faddr, fav = t.Field(faddr)
		if faddr == fa1 {
			t.CurAdd = 0
			return
		}
	}
}

// KeyDelete deletes the character at the cursor, shifting field contents left.
func (t *Terminal) KeyDelete() bool {
	addr0 := t.CurAdd
	faddr, fattr := t.Field(addr0)
	if faddr == addr0 { // on field attribute
		return false
	}
	if (fattr & 0x20) != 0 { // protected
		return false
	}

	var addr3 int
	if faddr == -1 { // no fields
		addr3 = addr0
	} else {
		// Search from faddr with offset 1, wrapping back to faddr
		addr3, _ = t.NextField(faddr, faddr, 1)
		if addr3 == -1 || addr3 == faddr {
			// Only one field on screen
			addr3 = addr0
		}
		t.PlaneFA[faddr] = Bit6(int(fattr | 1)) // Set MDT
	}

	addr1 := (addr0 + 1) % t.BufferSize                // source for copy
	addr2 := (addr3 - 1 + t.BufferSize) % t.BufferSize // last char in field

	if addr1 != addr3 {
		// Shift all planes left
		src := t.rcba(t.PlaneDC, addr1, addr3)
		t.ucba(t.PlaneDC, addr0, src)
		src = t.rcba(t.PlaneEH, addr1, addr3)
		t.ucba(t.PlaneEH, addr0, src)
		src = t.rcba(t.PlaneCS, addr1, addr3)
		t.ucba(t.PlaneCS, addr0, src)
		src = t.rcba(t.PlaneFG, addr1, addr3)
		t.ucba(t.PlaneFG, addr0, src)
		src = t.rcba(t.PlaneBG, addr1, addr3)
		t.ucba(t.PlaneBG, addr0, src)
	}

	// Clear last position
	t.PlaneDC[addr2] = 0
	t.PlaneEH[addr2] = 0
	t.PlaneCS[addr2] = 0
	t.PlaneFG[addr2] = 0
	t.PlaneBG[addr2] = 0

	return true
}

// KeyBackspace moves cursor left then deletes (if not on field boundary).
func (t *Terminal) KeyBackspace() bool {
	addr0 := t.CurAdd
	faddr, fattr := t.Field(addr0)
	if faddr == addr0 { // on field attribute
		return false
	}
	if (fattr & 0x20) != 0 { // protected
		return false
	}

	addr1 := (addr0 - 1 + t.BufferSize) % t.BufferSize
	if faddr == addr1 { // left is field attribute
		return false
	}

	t.CurAdd = addr1
	return t.KeyDelete()
}

// KeyHome moves the cursor to the first unprotected field position.
func (t *Terminal) KeyHome() {
	if t.IsProtected(0) {
		t.CurAdd = t.tab(0)
	} else {
		t.CurAdd = 0
	}
}

// KeyEnd moves the cursor to the end of data in the current field.
func (t *Terminal) KeyEnd() {
	caddr := t.CurAdd
	faddr, fattr := t.Field(caddr)
	if faddr == -1 {
		return
	}

	faddr1 := (faddr + 1) % t.BufferSize
	eaddr, _ := t.NextField(caddr, -1, 1)
	if faddr1 == eaddr {
		return // 0-length field
	}

	fieldDC := t.rcba(t.PlaneDC, faddr1, eaddr)
	// Find end of data (strip trailing nulls and blanks)
	offset := len(fieldDC)
	for offset > 0 && (fieldDC[offset-1] == 0x00 || fieldDC[offset-1] == 0x40) {
		offset--
	}

	caddr = (faddr1 + offset) % t.BufferSize
	if caddr == eaddr && !IsProtectedAttr(fattr) {
		caddr = (caddr - 1 + t.BufferSize) % t.BufferSize
	}

	t.CurAdd = caddr
}

// KeyEraseEOF erases from the cursor to the end of the field.
func (t *Terminal) KeyEraseEOF() bool {
	addr0 := t.CurAdd
	faddr, fattr := t.Field(addr0)
	if faddr == addr0 {
		return false
	}
	if (fattr & 0x20) != 0 {
		return false
	}

	var addr2 int
	if faddr == -1 {
		addr2 = addr0
	} else {
		addr2, _ = t.NextField(addr0, -1, 1)
		t.PlaneFA[faddr] = Bit6(int(fattr | 1)) // Set MDT
	}

	t.eraseRange(addr0, addr2)
	return true
}

// KeyEraseInput erases all unprotected fields and resets MDT.
func (t *Terminal) KeyEraseInput() {
	t.eraseInputFields(0, 0)
	t.ResetMDT()
	t.KeyHome()
}

// eraseInputFields erases content of all unprotected fields.
func (t *Terminal) eraseInputFields(saddr, eaddr int) {
	for i := 0; i < t.BufferSize; i++ {
		if t.PlaneFA[i] != 0 {
			fa := t.PlaneFA[i]
			if (fa & 0x20) == 0 { // unprotected
				start := (i + 1) % t.BufferSize
				// Find next field
				end, _ := t.NextField(start, -1, 0)
				if end == -1 {
					end = i
				}
				t.eraseRange(start, end)
			}
		}
	}
}

// KeyInsData inserts text at the cursor position in insert mode.
// Shifts existing field content to the right. Returns number of characters inserted.
func (t *Terminal) KeyInsData(text string) int {
	if t.IsKeyboardLocked() {
		return 0
	}

	addr0 := t.CurAdd
	faddr, fattr := t.Field(addr0)
	if faddr == addr0 || (fattr&0x20) != 0 {
		return 0
	}

	var addr2 int
	var datalen int
	if faddr == -1 {
		addr2 = addr0
		datalen = t.BufferSize
	} else {
		addr2, _ = t.NextField(addr0, -1, 1)
		if addr0 < addr2 {
			datalen = addr2 - addr0
		} else {
			datalen = t.BufferSize - addr0 + addr2
		}
	}

	if datalen < len(text) {
		text = text[:datalen]
	}

	// Count available space from end (trailing nulls/blanks)
	inslen := 0
	i := (addr2 - 1 + t.BufferSize) % t.BufferSize
	for inslen < len(text) {
		dc := t.PlaneDC[i]
		if dc != 0 && dc != 0x40 { // not null or space
			break
		}
		inslen++
		i = (i - 1 + t.BufferSize) % t.BufferSize
	}

	if inslen <= 0 {
		return 0
	}
	if inslen < len(text) {
		text = text[:inslen]
	}

	// Shift existing data right
	addr1 := (addr0 + inslen) % t.BufferSize
	addr3 := (i + 1) % t.BufferSize
	src := t.rcba(t.PlaneDC, addr0, addr3)
	t.ucba(t.PlaneDC, addr1, src)
	src = t.rcba(t.PlaneEH, addr0, addr3)
	t.ucba(t.PlaneEH, addr1, src)
	src = t.rcba(t.PlaneCS, addr0, addr3)
	t.ucba(t.PlaneCS, addr1, src)
	src = t.rcba(t.PlaneFG, addr0, addr3)
	t.ucba(t.PlaneFG, addr1, src)
	src = t.rcba(t.PlaneBG, addr0, addr3)
	t.ucba(t.PlaneBG, addr1, src)

	// Type the new characters
	t.KeyData(text)
	return len(text)
}

// KeyNewline moves the cursor to the start of the next row's unprotected field.
func (t *Terminal) KeyNewline() {
	addr0 := t.CurAdd
	line := addr0 / t.MaxCol
	addr1 := (line + 1) * t.MaxCol

	faddr, _ := t.Field(0)
	if faddr == -1 { // no fields
		t.CurAdd = addr1 % t.BufferSize
	} else {
		addr1 = (addr1 - 1) % t.BufferSize
		t.CurAdd = addr1
		t.KeyTab()
	}
}

// PasteData pastes multi-line text, advancing across fields and rows.
func (t *Terminal) PasteData(data string) {
	if t.IsKeyboardLocked() {
		return
	}

	ca0 := t.CurAdd
	for _, ch := range data {
		if ch == '\n' {
			t.KeyNewline()
			continue
		}
		if ch == '\r' {
			continue
		}
		t.KeyData(string(ch))
	}
	t.CurAdd = ca0
}

// ── Circular Buffer Helpers ──────────────────────────────────────────

// rcba reads from a circular byte array from start to stop (exclusive).
func (t *Terminal) rcba(buf []byte, start, stop int) []byte {
	if start == stop {
		return nil
	}
	if start < stop {
		result := make([]byte, stop-start)
		copy(result, buf[start:stop])
		return result
	}
	// Wraps around
	result := make([]byte, 0, len(buf)-start+stop)
	result = append(result, buf[start:]...)
	result = append(result, buf[:stop]...)
	return result
}

// ucba writes to a circular byte array starting at start.
func (t *Terminal) ucba(dst []byte, start int, src []byte) {
	for i, b := range src {
		dst[(start+i)%len(dst)] = b
	}
}

// eraseRange clears all planes from saddr to eaddr (exclusive).
func (t *Terminal) eraseRange(saddr, eaddr int) {
	if saddr == eaddr {
		return
	}
	if saddr < eaddr {
		for i := saddr; i < eaddr; i++ {
			t.PlaneDC[i] = 0
			t.PlaneEH[i] = 0
			t.PlaneCS[i] = 0
			t.PlaneFG[i] = 0
			t.PlaneBG[i] = 0
		}
	} else {
		for i := saddr; i < t.BufferSize; i++ {
			t.PlaneDC[i] = 0
			t.PlaneEH[i] = 0
			t.PlaneCS[i] = 0
			t.PlaneFG[i] = 0
			t.PlaneBG[i] = 0
		}
		for i := 0; i < eaddr; i++ {
			t.PlaneDC[i] = 0
			t.PlaneEH[i] = 0
			t.PlaneCS[i] = 0
			t.PlaneFG[i] = 0
			t.PlaneBG[i] = 0
		}
	}
}
