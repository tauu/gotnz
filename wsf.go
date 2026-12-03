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
	"encoding/binary"
	"fmt"
	"math"
)

// ReadState tracks the terminal's read state for retries.
type ReadState int

const (
	ReadStateNormal ReadState = iota
	ReadStateRetryRead
	ReadStateRetryEnter
)

// DDM request identifiers (3-byte keys from the structured field).
const (
	DDMOpenRequest    = 0xD00012 // Open
	DDMSetCursor      = 0xD04511 // Set Cursor
	DDMGetRequest     = 0xD04611 // Get
	DDMInsertRequest  = 0xD04711 // Insert
	DDMDataRequest    = 0xD04704 // Data
	DDMCloseRequest   = 0xD04112 // Close
)

// ProcessWSF processes a Write Structured Field (WSF) payload.
// The input data starts AFTER the 0xF3 command byte.
func (t *Terminal) ProcessWSF(data []byte) {
	if len(data) < 3 {
		// Some servers send the structured field without a proper length prefix.
		// Try to process the entire data as a single structured field.
		if len(data) >= 1 {
			t.dispatchWSF(data)
		}
		return
	}

	i := 0
	for i < len(data) {
		if i+2 > len(data) {
			break
		}
		sfLen := int(binary.BigEndian.Uint16(data[i : i+2]))
		if sfLen == 0 {
			sfLen = len(data) - i
		}
		if sfLen < 3 || i+sfLen > len(data) {
			// Treat remaining data as a single structured field (no length prefix)
			t.dispatchWSF(data[i:])
			return
		}

		t.dispatchWSF(data[i+2 : i+sfLen])
		i += sfLen
	}
}

// dispatchWSF dispatches a single structured field by its ID byte.
func (t *Terminal) dispatchWSF(sf []byte) {
	if len(sf) < 1 {
		return
	}
	sfID := sf[0]

	switch sfID {
	case 0x01: // Read Partition
		t.processWSFReadPartition(sf)
	case 0x03: // Erase/Reset
		t.processWSFEraseReset(sf)
	case 0x09: // Set Reply Mode
		t.processWSFSetReplyMode(sf)
	case 0x40: // Outbound 3270DS
		t.processWSFOutbound3270DS(sf)
	case 0xD0: // DDM
		t.processWSFDDM(sf)
	default:
		t.logger().Warn("WSF unknown structured field ID", "sfID", fmt.Sprintf("0x%02x", sfID))
	}
}

// processWSFReadPartition handles Read Partition structured field (0x01).
// sf[0]=0x01 (sfID), sf[1]=PID, sf[2]=type
func (t *Terminal) processWSFReadPartition(sf []byte) {
	if len(sf) < 3 {
		t.logger().Warn("Read Partition too short", "bytes", len(sf))
		return
	}
	pid := sf[1]     // Partition ID (0x00-0x7E for read ops, 0xFF for query ops)
	rpType := sf[2]  // Read Partition type

	t.logger().Debug("Read Partition", "pid", fmt.Sprintf("0x%02x", pid), "type", fmt.Sprintf("0x%02x", rpType))

	switch rpType {
	case 0x02: // Query
		t.QueryReply()
	case 0x03: // Query List
		t.QueryReply()
	case 0x6E: // Read Modified All (RMA)
		t.ReadState = ReadStateRetryRead
		t.sendAID(0x61, false)
	case 0xF2: // Read Buffer (RB)
		t.ReadState = ReadStateRetryRead
		t.AID = 0x61
		t.ReadBuffer()
	case 0xF6: // Read Modified (RM)
		t.ReadState = ReadStateRetryRead
		t.sendAID(0x61, true)
	default:
		t.logger().Warn("Read Partition unknown type", "type", fmt.Sprintf("0x%02x", rpType))
	}
}

// processWSFEraseReset handles Erase/Reset structured field (0x03).
// sf[0]=0x03 (sfID), sf[1]=flag
func (t *Terminal) processWSFEraseReset(sf []byte) {
	if len(sf) < 2 {
		t.logger().Warn("Erase/Reset too short", "bytes", len(sf))
		return
	}
	t.logger().Debug("Erase/Reset structured field")
	t.Erase()
}

// processWSFSetReplyMode handles Set Reply Mode structured field (0x09).
// sf[0]=0x09 (sfID), sf[1]=PID, sf[2]=mode
func (t *Terminal) processWSFSetReplyMode(sf []byte) {
	if len(sf) < 3 {
		t.logger().Warn("Set Reply Mode too short", "bytes", len(sf))
		return
	}
	pid := sf[1]
	mode := sf[2]
	t.logger().Debug("Set Reply Mode", "pid", fmt.Sprintf("0x%02x", pid), "mode", mode)

	t.ReplyMode = int(mode)
	if mode <= 1 {
		t.ReplyCAttrs = nil
	} else if mode == 2 {
		t.ReplyCAttrs = make([]byte, len(sf)-3)
		copy(t.ReplyCAttrs, sf[3:])
	}
}

// processWSFOutbound3270DS handles Outbound 3270DS structured field (0x40).
// sf[0]=0x40 (sfID), sf[1]=PID, sf[2]=cmd, sf[3:]=WCC+data
func (t *Terminal) processWSFOutbound3270DS(sf []byte) {
	if len(sf) < 3 {
		t.logger().Warn("Outbound 3270DS too short", "bytes", len(sf))
		return
	}
	// pid := sf[1] // Partition ID  
	cmd := sf[2]
	t.logger().Debug("Outbound 3270DS", "cmd", fmt.Sprintf("0x%02x", cmd))

	switch cmd {
	case 0xF1, 0x01: // Write
		t.mu.Lock()
		t.processWrite(sf[3:])
		t.mu.Unlock()
	case 0xF5, 0x05: // Erase/Write
		t.mu.Lock()
		t.Erase()
		t.processWrite(sf[3:])
		t.mu.Unlock()
	case 0x7E, 0x0D: // Erase/Write Alternate
		t.mu.Lock()
		t.Erase()
		t.processWrite(sf[3:])
		t.mu.Unlock()
	case 0xF6, 0x06: // Read Modified
		t.sendAID(t.AID, true)
	case 0x6E, 0x0E: // Read Modified All
		t.sendAID(t.AID, false)
	case 0xF2, 0x02: // Read Buffer
		t.ReadBuffer()
	case 0x6F, 0x0F: // Erase All Unprotected
		t.processEAU()
	default:
		t.logger().Warn("Outbound 3270DS unknown embedded command", "cmd", fmt.Sprintf("0x%02x", cmd))
	}
}

// processEAU processes the Erase All Unprotected command.
func (t *Terminal) processEAU() {
	t.logger().Debug("Erase All Unprotected")
	for i := 0; i < t.BufferSize; i++ {
		if t.PlaneFA[i] == 0 && !t.IsProtected(i) {
			t.PlaneDC[i] = 0x00
			t.PlaneEH[i] = 0x00
			t.PlaneCS[i] = 0x00
			t.PlaneFG[i] = 0x00
			t.PlaneBG[i] = 0x00
		}
	}
	t.ResetMDT()
	t.KeyHome()
	t.RestoreKeyboard()
}

// processWSFDDM handles DDM structured field (0xD0).
// sf[0]=0xD0 (sfID), sf[1:3]=DDM code bytes
func (t *Terminal) processWSFDDM(sf []byte) {
	if len(sf) < 3 {
		t.logger().Warn("DDM too short", "bytes", len(sf))
		return
	}

	// DDM request is identified by 3 bytes starting at sf[0]
	ddmReq := (int(sf[0]) << 16) | (int(sf[1]) << 8) | int(sf[2])
	
	switch ddmReq {
	case DDMOpenRequest: // 0xD00012
		t.processDDMOpen(sf)
	case DDMSetCursor: // 0xD04511
		t.processDDMSetCursor(sf)
	case DDMGetRequest: // 0xD04611
		t.processDDMGet(sf)
	case DDMInsertRequest: // 0xD04711
		t.processDDMInsert(sf)
	case DDMDataRequest: // 0xD04704
		t.processDDMData(sf)
	case DDMCloseRequest: // 0xD04112
		t.processDDMClose(sf)
	default:
		t.logger().Warn("DDM unknown request", "req", fmt.Sprintf("0x%06x", ddmReq))
	}
}

// DDM handler implementations (processDDMOpen, processDDMGet, etc.) are in ddm.go

// QueryReply sends a comprehensive Query Reply to the host.
// Ported from Python's __query_reply method.
func (t *Terminal) QueryReply() {
	t.logger().Debug("sending Query Reply")
	rec := []byte{0x88} // Structured Field AID

	// --- Summary Query Reply (0x80) ---
	summary := []byte{0x80} // QCODE Summary
	summary = append(summary, 0x80) // Summary
	summary = append(summary, 0x81) // Usable Area
	summary = append(summary, 0x85) // Character Sets
	if t.CapableColor {
		summary = append(summary, 0x86) // Color
	}
	summary = append(summary, 0x87) // Highlight
	summary = append(summary, 0x88) // Reply Modes
	summary = append(summary, 0x95) // DDM
	summary = append(summary, 0xA6) // Implicit Partitions
	rec = append(rec, t.wrapQueryReply(summary)...)

	// --- Usable Area Query Reply (0x81) ---
	ua := []byte{0x81}
	ua = append(ua, 0x01) // Flags: 12/14-bit addressing
	ua = append(ua, 0x00) // Flags
	ua = appendUint16(ua, clampUint16(t.MaxCol)) // Width
	ua = appendUint16(ua, clampUint16(t.MaxRow)) // Height
	ua = append(ua, 0x00) // Units: inches
	ua = appendUint16(ua, 1)  // Xr numerator
	ua = appendUint16(ua, 96) // Xr denominator
	ua = appendUint16(ua, 1)  // Yr numerator
	ua = appendUint16(ua, 96) // Yr denominator
	ua = append(ua, 0x06) // AW default cell width
	ua = append(ua, 0x0C) // AH default cell height
	rec = append(rec, t.wrapQueryReply(ua)...)

	// --- Implicit Partitions Query Reply (0xA6) ---
	ip := []byte{0xA6}
	ip = append(ip, 0x00, 0x00) // Flags reserved
	ip = append(ip, 0x0B) // Length of self-defining parameter
	ip = append(ip, 0x01) // Implicit Partition Sizes
	ip = append(ip, 0x00) // Flags reserved
	ip = appendUint16(ip, clampUint16(t.MaxCol))    // WD (default)
	ip = appendUint16(ip, clampUint16(t.MaxRow))    // HD (default)
	ip = appendUint16(ip, clampUint16(t.AltMaxCol)) // WA (alternate)
	ip = appendUint16(ip, clampUint16(t.AltMaxRow)) // HA (alternate)
	rec = append(rec, t.wrapQueryReply(ip)...)

	// --- Character Sets Query Reply (0x85) ---
	cs := []byte{0x85}
	cs = append(cs, 0x02) // Flags: GE supported
	cs = append(cs, 0x00) // Flags
	cs = append(cs, 0x06) // SDW default slot width
	cs = append(cs, 0x0C) // SDH default slot height
	cs = append(cs, 0x00, 0x00, 0x00, 0x00) // FORM types
	cs = append(cs, 0x07) // DL descriptor length
	// Descriptor 1
	cs = append(cs, 0x00) // SET
	cs = append(cs, 0x00) // Flags
	cs = append(cs, 0x00) // LCID
	cs = appendUint16(cs, 0x00E2) // Character set number (cp037)
	cs = appendUint16(cs, 0x0025) // Code page number
	rec = append(rec, t.wrapQueryReply(cs)...)

	// --- Highlight Query Reply (0x87) ---
	hl := []byte{0x87}
	hl = append(hl, 0x05) // 5 pairs
	hl = append(hl, 0x00, 0xF0) // default -> normal
	hl = append(hl, 0xF1, 0xF1) // blink -> blink
	hl = append(hl, 0xF2, 0xF2) // reverse -> reverse
	hl = append(hl, 0xF4, 0xF4) // underscore
	hl = append(hl, 0xF8, 0xF8) // intensify
	rec = append(rec, t.wrapQueryReply(hl)...)

	// --- Reply Modes Query Reply (0x88) ---
	rm := []byte{0x88}
	rm = append(rm, 0x00) // Field Mode
	rm = append(rm, 0x01) // Extended Field Mode
	rm = append(rm, 0x02) // Character Mode
	rec = append(rec, t.wrapQueryReply(rm)...)

	// --- DDM Query Reply (0x95) ---
	ddm := []byte{0x95}
	ddm = append(ddm, 0x00, 0x00)         // Flags reserved
	ddm = appendUint16(ddm, clampUint16(t.DDMLimIn)) // LIMIN
	ddm = appendUint16(ddm, clampUint16(t.DDMLimIn)) // LIMOUT
	ddm = append(ddm, 0x01)               // NSS
	ddm = append(ddm, 0x01)               // DDMSS
	rec = append(rec, t.wrapQueryReply(ddm)...)

	// --- Color Query Reply (0x86) --- (only if capable)
	if t.CapableColor {
		cr := []byte{0x86}
		cr = append(cr, 0x00) // flags
		cr = append(cr, 0x08) // NP 8 pairs
		cr = append(cr, 0x00, 0xF4) // Default -> Green
		cr = append(cr, 0xF1, 0xF1) // Blue
		cr = append(cr, 0xF2, 0xF2) // Red
		cr = append(cr, 0xF3, 0xF3) // Pink
		cr = append(cr, 0xF4, 0xF4) // Green
		cr = append(cr, 0xF5, 0xF5) // Turquoise
		cr = append(cr, 0xF6, 0xF6) // Yellow
		cr = append(cr, 0xF7, 0xF7) // White
		rec = append(rec, t.wrapQueryReply(cr)...)
	}

	t.Send3270Data(rec)
}

// wrapQueryReply wraps a query reply body with 0x81 prefix and 2-byte length.
func (t *Terminal) wrapQueryReply(body []byte) []byte {
	// Prepend 0x81 (Query Reply indicator)
	data := append([]byte{0x81}, body...)
	// Prepend 2-byte length (includes the length field itself)
	totalLen := len(data) + 2
	result := make([]byte, 2+len(data))
	binary.BigEndian.PutUint16(result[0:2], clampUint16(totalLen))
	copy(result[2:], data)
	return result
}

// ReadBuffer sends the full buffer contents to the host.
func (t *Terminal) ReadBuffer() {
	t.logger().Debug("Read Buffer (RB)")
	// Build: AID, cursor address, then all buffer positions
	var buf []byte
	buf = append(buf, t.AID)
	buf = append(buf, t.AddressBytes(t.CurAdd)...)

	for i := 0; i < t.BufferSize; i++ {
		if t.PlaneFA[i] != 0 {
			// Field attribute: send SF order + attribute
			buf = append(buf, 0x1D) // SF
			buf = append(buf, t.PlaneFA[i])
		} else {
			buf = append(buf, t.PlaneDC[i])
		}
	}

	t.Send3270Data(buf)
}

// ReadModified handles Read Modified (0xF6) command.
func (t *Terminal) ReadModified() {
	t.logger().Debug("Read Modified (RM)")
	if t.DDMLastData != nil && t.DDMOpen {
		// Retransmit last DDM data
		t.Send3270Data(t.DDMLastData)
	} else {
		t.sendAID(t.AID, true)
	}
}

// sendAID sends the current AID and modified fields.
func (t *Terminal) sendAID(aid byte, short bool) {
	if short && aid >= 0x6B && aid <= 0x6F {
		// PA1/PA2/PA3 or CLEAR: short read (just send AID)
		t.Send3270Data([]byte{aid})
		return
	}
	data := t.GenerateReadBuffer(aid)
	t.Send3270Data(data)
}

// Send3270Data wraps data with TN3270E header (if applicable), escapes IAC bytes, and appends IAC EOR.
// When OnSendRaw is set, the raw 3270 payload is delivered directly to OnSendRaw without Telnet framing.
func (t *Terminal) Send3270Data(data []byte) {
	if t.OnSendRaw != nil {
		payload := make([]byte, len(data))
		copy(payload, data)
		if err := t.OnSendRaw(payload); err != nil {
			t.logger().Error("OnSendRaw error", "err", err)
			return
		}
		t.mu.Lock()
		t.BytesSent += len(payload)
		t.mu.Unlock()
		return
	}
	var out []byte
	if t.TN3270EActive {
		hdr := make([]byte, 5)
		hdr[0] = DT_3270_DATA              // Data-Type
		hdr[1] = 0x00                      // Request-Flag
		hdr[2] = 0x00                      // Response-Flag
		binary.BigEndian.PutUint16(hdr[3:5], t.SeqNumber)
		t.SeqNumber++
		out = append(out, hdr...)
	}
	// Escape any IAC (0xFF) bytes in the data payload
	for _, b := range data {
		out = append(out, b)
		if b == IAC {
			out = append(out, IAC) // IAC IAC = escaped 0xFF
		}
	}
	out = append(out, IAC, EOR)
	if err := t.SendCommand(out); err != nil {
		t.logger().Error("failed to send 3270 data", "err", err)
	}
}

// clampUint16 safely converts a non-negative int to uint16, clamping out-of-range values.
func clampUint16(v int) uint16 {
	if v < 0 {
		return 0
	}
	if v > math.MaxUint16 {
		return math.MaxUint16
	}
	return uint16(v)
}

// appendUint16 appends a big-endian uint16 to a byte slice.
func appendUint16(b []byte, v uint16) []byte {
	return binary.BigEndian.AppendUint16(b, v)
}

// Ensure fmt is used (for future error formatting)
var _ = fmt.Errorf
