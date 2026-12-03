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
	"bytes"
	"fmt"
)

// ResetMDT resets the Modified Data Tag (MDT) for all fields in the buffer.
func (t *Terminal) ResetMDT() {
	for i := 0; i < t.BufferSize; i++ {
		if t.PlaneFA[i] != 0 {
			// turn off MDT bit
			t.PlaneFA[i] &= ^byte(1)
			t.PlaneFA[i] = Bit6(int(t.PlaneFA[i])) // Ensures valid Bit6 encoding
		}
	}
}

// Process3270DS processes an inbound 3270 Data Stream payload.
func (t *Terminal) Process3270DS(data []byte) error {
	if len(data) == 0 {
		return nil
	}

	var responseFlag byte
	var seqNumber uint16

	// If TN3270E is active, strip the 5-byte header
	if t.TN3270EActive {
		if len(data) < 5 {
			t.logger().Warn("TN3270E record too short", "bytes", len(data))
			return nil
		}
		hdr := ParseTN3270EHeader(data)
		data = data[5:]
		responseFlag = hdr.ResponseFlag
		seqNumber = hdr.SeqNumber
		
		switch hdr.DataType {
		case DT_3270_DATA:
			// Continue to process as 3270 data stream below
		case DT_RESPONSE:
			t.logger().Debug("TN3270E RESPONSE received", "seq", hdr.SeqNumber)
			return nil
		case DT_BIND_IMAGE:
			t.logger().Debug("TN3270E BIND-IMAGE received", "bytes", len(data))
			t.processBindImage(data)
			return nil
		case DT_UNBIND:
			t.logger().Debug("TN3270E UNBIND received")
			return nil
		case DT_SSCP_LU:
			t.logger().Debug("TN3270E SSCP-LU-DATA received", "bytes", len(data))
			// SSCP-LU data is typically the host logon screen text
			// Process similarly to 3270 data
		default:
			t.logger().Warn("TN3270E unhandled data-type", "dataType", hdr.DataType)
			return nil
		}
		
		if len(data) == 0 {
			return nil
		}
	}

	cmd := data[0]

	switch cmd {
	case 0xF1: // Write
		t.mu.Lock()
		t.processWrite(data[1:])
		t.mu.Unlock()
	case 0xF5: // Erase/Write
		t.mu.Lock()
		t.Erase()
		t.processWrite(data[1:])
		t.mu.Unlock()
	case 0x7E: // Erase/Write Alternate
		t.mu.Lock()
		t.Erase()
		t.processWrite(data[1:])
		t.mu.Unlock()
	case 0xF3, 0x11: // Write Structured Field
		t.ProcessWSF(data[1:])
	case 0xF2, 0x02: // Read Buffer
		t.AID = 0x60 // AID_NONE if not set
		t.ReadBuffer()
	case 0xF6, 0x06: // Read Modified
		t.ReadModified()
	case 0x6E: // Read Modified All
		t.sendAID(t.AID, false)
	case 0x6F, 0x0F: // Erase All Unprotected
		t.processEAU()
	case 0x01: // Write (short form)
		t.mu.Lock()
		t.processWrite(data[1:])
		t.mu.Unlock()
	case 0x05: // Erase/Write (short form)
		t.mu.Lock()
		t.Erase()
		t.processWrite(data[1:])
		t.mu.Unlock()
	case 0x0D: // Erase/Write Alternate (short form)
		t.mu.Lock()
		t.Erase()
		t.processWrite(data[1:])
		t.mu.Unlock()
	default:
		t.logger().Warn("unhandled 3270 DS command", "cmd", fmt.Sprintf("0x%02x", cmd), "data", fmt.Sprintf("%x", data))
	}

	// Send TN3270E RESPONSE if required
	if t.TN3270EActive && responseFlag == RF_ALWAYS_RESPONSE {
		resp := BuildTN3270EResponse(seqNumber, true)
		t.Send3270Data(resp)
	}

	// Notify wait primitives that a screen update occurred
	t.NotifyUpdate()

	if t.OnRefresh != nil {
		t.OnRefresh()
	}

	return nil
}

// processBindImage processes a TN3270E BIND-IMAGE to extract screen dimensions.
func (t *Terminal) processBindImage(data []byte) {
	// BIND image format: byte 6-7 contain presentation space sizes
	// See SNA Formats reference for full BIND structure
	if len(data) >= 23 {
		// Bytes 20-21 typically contain the default screen size (rows, cols)
		altRows := int(data[20])
		altCols := int(data[21])
		if altRows > 0 && altCols > 0 {
			t.logger().Debug("BIND image alternate screen size", "rows", altRows, "cols", altCols)
			t.AltMaxRow = altRows
			t.AltMaxCol = altCols
		}
		
		defRows := int(data[22])
		defCols := int(data[23])
		if defRows > 0 && defCols > 0 {
			t.logger().Debug("BIND image default screen size", "rows", defRows, "cols", defCols)
			t.MaxRow = defRows
			t.MaxCol = defCols
			t.BufferSize = t.MaxRow * t.MaxCol
			t.Erase() // Re-initialize buffers with new size
		}
	}
}


func (t *Terminal) processWrite(data []byte) {
	if len(data) == 0 {
		return
	}
	wcc := data[0]

	if wcc&0x01 != 0 { // Reset modified data bit
		t.ResetMDT()
	}
	if wcc&0x40 != 0 { // Reset partition
		// t.ResetPartition() - stubbed
	}
	if wcc&0x04 != 0 { // Alarm
		t.logger().Debug("3270 alarm")
	}
	if wcc&0x02 != 0 { // Keyboard restore
		t.restoreKeyboardLocked()
	}

	t.processOrdersData(data[1:])
}

func (t *Terminal) processOrdersData(data []byte) {
	t.BufAdd = t.CurAdd
	var procEH byte = 0
	var procCS byte = 0
	var procFG byte = 0
	var procBG byte = 0

	i := 0
	for i < len(data) {
		b := data[i]

		// Order detection (starts with some control characters, mostly < 0x40)
		switch b {
		case 0x11: // Set Buffer Address (SBA)
			if i+2 < len(data) {
				addr, err := t.Address(data[i+1 : i+3])
				if err == nil && t.CheckAddress(addr) == nil {
					t.BufAdd = addr
				}
				i += 3
			} else {
				i = len(data)
			}
		case 0x1D: // Start Field (SF)
			if i+1 < len(data) {
				fattr := data[i+1]
				t.PlaneDC[t.BufAdd] = 0
				t.PlaneFA[t.BufAdd] = Bit6(int(fattr))
				t.PlaneEH[t.BufAdd] = 0
				t.PlaneCS[t.BufAdd] = 0
				t.PlaneFG[t.BufAdd] = 0
				t.PlaneBG[t.BufAdd] = 0
				t.BufAdd = (t.BufAdd + 1) % t.BufferSize
				i += 2
			} else {
				i = len(data)
			}
		case 0x28: // Set Attribute (SA)
			if i+2 < len(data) {
				cat := data[i+1]
				cav := data[i+2]
				switch cat {
				case 0x00: // Reset all
					procEH = 0
					procCS = 0
					procFG = 0
					procBG = 0
				case 0x41: // Extended Highlighting
					procEH = cav
				case 0x42: // Foreground Color
					procFG = cav
				case 0x43: // Character Set
					procCS = cav
				case 0x45: // Background Color
					procBG = cav
				}
				i += 3
			} else {
				i = len(data)
			}
		case 0x13: // Insert Cursor (IC)
			t.CurAdd = t.BufAdd
			i++
		case 0x05: // Program Tab (PT)
			// PT advances to the next unprotected field.
			// If currently in an unprotected field, null-fills to end of field first.
			faddr, fattr := t.Field(t.BufAdd)
			if faddr != -1 && (fattr&0x20) == 0 {
				// In an unprotected field: null-fill to end of field
				endFA, _ := t.NextField(t.BufAdd, -1, 0)
				if endFA != -1 {
					pos := t.BufAdd
					for pos != endFA {
						if t.PlaneFA[pos] == 0 {
							t.PlaneDC[pos] = 0
							t.PlaneEH[pos] = 0
							t.PlaneCS[pos] = 0
							t.PlaneFG[pos] = 0
							t.PlaneBG[pos] = 0
						}
						pos = (pos + 1) % t.BufferSize
					}
				}
			}
			// Then advance to first position of next unprotected field
			t.BufAdd = t.tab(t.BufAdd)
			i++
		case 0x08: // Graphic Escape (GE) - charset 1 character
			if i+1 < len(data) {
				char := data[i+1]
				t.PlaneDC[t.BufAdd] = char
				t.PlaneFA[t.BufAdd] = 0
				t.PlaneEH[t.BufAdd] = procEH
				t.PlaneCS[t.BufAdd] = 0xF1 // Mark as charset 1 (APL/graphic)
				t.PlaneFG[t.BufAdd] = procFG
				t.PlaneBG[t.BufAdd] = procBG
				t.BufAdd = (t.BufAdd + 1) % t.BufferSize
				i += 2
			} else {
				i = len(data)
			}
		case 0x3C: // Repeat to Address (RA)
			if i+3 < len(data) {
				stopAddr, _ := t.Address(data[i+1 : i+3])
				if err := t.CheckAddress(stopAddr); err != nil {
					t.logger().Warn("RA address out of bounds", "addr", stopAddr, "err", err)
					i += 4
					continue
				}
				char := data[i+3]
				
				rlen := 0
				if t.BufAdd < stopAddr {
					rlen = stopAddr - t.BufAdd
				} else if stopAddr < t.BufAdd {
					rlen = stopAddr + t.BufferSize - t.BufAdd
				} else {
					rlen = t.BufferSize
				}
				
				for j := 0; j < rlen; j++ {
					idx := (t.BufAdd + j) % t.BufferSize
					t.PlaneDC[idx] = char
					t.PlaneFA[idx] = 0
					t.PlaneEH[idx] = procEH
					t.PlaneCS[idx] = procCS
					t.PlaneFG[idx] = procFG
					t.PlaneBG[idx] = procBG
				}
				t.BufAdd = stopAddr
				i += 4
			} else {
				i = len(data)
			}
		case 0x12: // Erase Unprotected to Address (EUA)
			if i+2 < len(data) {
				addr, _ := t.Address(data[i+1 : i+3])
				if err := t.CheckAddress(addr); err != nil {
					t.logger().Warn("EUA address out of bounds", "addr", addr, "err", err)
					i += 3
					continue
				}
				// Basic implementation
				start := t.BufAdd
				end := addr
				if end <= start {
					end += t.BufferSize
				}
				for j := start; j < end; j++ {
					idx := j % t.BufferSize
					if t.PlaneFA[idx] == 0 && !t.IsProtected(idx) {
						t.PlaneDC[idx] = 0x00
					}
				}
				t.BufAdd = addr
				i += 3
			} else {
				i = len(data)
			}
		case 0x29: // Start Field Extended (SFE)
			if i+1 < len(data) {
				numPairs := int(data[i+1])
				ptr := i + 2
				
				t.PlaneDC[t.BufAdd] = 0
				t.PlaneFA[t.BufAdd] = 0x40 // default
				t.PlaneEH[t.BufAdd] = 0
				t.PlaneCS[t.BufAdd] = 0
				t.PlaneFG[t.BufAdd] = 0
				t.PlaneBG[t.BufAdd] = 0
				
				for p := 0; p < numPairs && ptr+1 < len(data); p++ {
					typ := data[ptr]
					val := data[ptr+1]
					ptr += 2
					
					switch typ {
					case 0xC0: // field attribute
						t.PlaneFA[t.BufAdd] = Bit6(int(val))
					case 0x41: t.PlaneEH[t.BufAdd] = val
					case 0x42: t.PlaneFG[t.BufAdd] = val
					case 0x43: t.PlaneCS[t.BufAdd] = val
					case 0x45: t.PlaneBG[t.BufAdd] = val
					}
				}
				t.BufAdd = (t.BufAdd + 1) % t.BufferSize
				i = ptr
			} else {
				i = len(data)
			}
		case 0x2C: // Modify Field (MF)
			if i+1 < len(data) {
				numPairs := int(data[i+1])
				ptr := i + 2
				for p := 0; p < numPairs && ptr+1 < len(data); p++ {
					typ := data[ptr]
					val := data[ptr+1]
					ptr += 2
					switch typ {
					case 0xC0: t.PlaneFA[t.BufAdd] = Bit6(int(val))
					case 0x41: t.PlaneEH[t.BufAdd] = val
					case 0x42: t.PlaneFG[t.BufAdd] = val
					case 0x43: t.PlaneCS[t.BufAdd] = val
					case 0x45: t.PlaneBG[t.BufAdd] = val
					}
				}
				t.BufAdd = (t.BufAdd + 1) % t.BufferSize
				i = ptr
			} else {
				i = len(data)
			}
		default:
			// Regular text data
			// 3270 orders usually have some fixed constants, but if not recognized, treat as data byte.
			// Specifically orders are often >= 0x00 and < 0x40, but some EBCDIC chars map here too
			// In true implementation, regex helps find orders, but we can do byte-by-byte for now if it doesn't match a known order.
			
			// EBCDIC printable character
			t.PlaneDC[t.BufAdd] = b
			t.PlaneFA[t.BufAdd] = 0
			t.PlaneEH[t.BufAdd] = procEH
			t.PlaneCS[t.BufAdd] = procCS
			t.PlaneFG[t.BufAdd] = procFG
			t.PlaneBG[t.BufAdd] = procBG
			t.BufAdd = (t.BufAdd + 1) % t.BufferSize
			i++
		}
	}
}

// GenerateReadBuffer generates outbound AID response including modified fields.
func (t *Terminal) GenerateReadBuffer(aid byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(aid)

	addrBytes := t.AddressBytes(t.CurAdd)
	buf.Write(addrBytes)

	selectorPenNoData := aid == 0x7E && t.ReadState == ReadStateRetryEnter

	// Read Modified algorithm: Scan for fields with MDT bit set.
	for i := 0; i < t.BufferSize; i++ {
		fa := t.PlaneFA[i]
		if fa != 0 && (fa&0x01) != 0 {
			// Found a modified field (MDT bit set at bit 0).
			buf.WriteByte(0x11) // Set Buffer Address (SBA)
			buf.Write(t.AddressBytes((i + 1) % t.BufferSize))

			if selectorPenNoData {
				continue
			}

			// Write field data: starting from (i+1) until the next field attribute or buffer end.
			for j := 1; j < t.BufferSize; j++ {
				pos := (i + j) % t.BufferSize
				if t.PlaneFA[pos] != 0 {
					// Hit the next field's attribute byte.
					break
				}
				// Skip nulls; send non-zero character data.
				if t.PlaneDC[pos] != 0 {
					buf.WriteByte(t.PlaneDC[pos])
				}
			}
		}
	}

	return buf.Bytes()
}
