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
)

// processDDMOpen handles the DDM Open request (D00012).
// Ported from Python _process_ddm_0xd00012.
// Note: sf has the 2-byte structured-field length prefix stripped, so sf[0:3] is D00012.
func (t *Terminal) processDDMOpen(sf []byte) {
	if len(sf) < 33 {
		t.logger().Warn("DDM Open too short", "bytes", len(sf))
		return
	}
	isUpload := sf[12] == 1
	if isUpload {
		t.logger().Debug("DDM Open request", "direction", "upload")
	} else {
		t.logger().Debug("DDM Open request", "direction", "download")
	}

	// Parse FT:DATA / FT:MSG file name to determine transfer mode.
	// Byte 24 (offset 26 with 2-byte SF length): 3 = no record size header, 8 = has record size header.
	var ftStr string
	if sf[24] == 3 && len(sf) >= 33 {
		ftStr = string(sf[26:33])
	} else if sf[24] == 8 && len(sf) >= 39 {
		ftStr = string(sf[32:39])
	} else {
		t.sendDDMError(0xD0, 0x00, 0x08, 0x01, 0x00)
		t.logger().Warn("DDM Open unexpected header", "hdrByte", sf[24])
		return
	}

	t.mu.Lock()
	t.DDMOpen = true
	t.DDMUpload = isUpload
	t.DDMRecNum = 0
	t.DDMMsg = ""
	t.DDMData = (ftStr == "FT:DATA")
	t.DDMAscii = (ftStr != "FT:DATA")
	hasFile := t.DDMFile != nil
	t.mu.Unlock()
	t.logger().Debug("DDM Open parsed", "ft", ftStr, "data", t.DDMData, "ascii", t.DDMAscii)

	// Send Open Acknowledgement: 0x88, then len(2), D00009
	rec := []byte{0x88}
	isf := []byte{0xD0, 0x00, 0x09}
	isfLen := make([]byte, 2)
	binary.BigEndian.PutUint16(isfLen, clampUint16(len(isf)+2))
	rec = append(rec, isfLen...)
	rec = append(rec, isf...)
	t.logger().Debug("DDM sending Open Acknowledgement")
	t.Send3270Data(rec)

	// For uploads, pre-read the first chunk
	if isUpload && hasFile {
		t.DDMPendISF = nil
		t.DDMNextChunk()
	}
}

// processDDMSetCursor handles the DDM Set Cursor request (D04511).
func (t *Terminal) processDDMSetCursor(sf []byte) {
	t.logger().Debug("DDM Set Cursor request")
	if !t.DDMOpen {
		t.sendDDMError(0xD0, 0x45, 0x08, 0x60, 0x00)
		t.logger().Warn("DDM Set Cursor unexpected: DDM not open")
	}
}

// processDDMGet handles the DDM Get request (D04611).
// For uploads, sends pre-read data chunk to host.
// Ported from Python _process_ddm_0xd04611.
func (t *Terminal) processDDMGet(sf []byte) {
	t.logger().Debug("DDM Get request")

	if !t.DDMOpen {
		t.sendDDMError(0xD0, 0x46, 0x08, 0x60, 0x00)
		t.logger().Warn("DDM Get unexpected: DDM not open")
		return
	}

	data := t.DDMPendISF
	rec := []byte{0x88}

	if len(data) == 0 {
		// Past end of file
		isf := []byte{0xD0, 0x46, 0x08, 0x69, 0x04, 0x22, 0x00}
		isfLen := make([]byte, 2)
		binary.BigEndian.PutUint16(isfLen, clampUint16(len(isf)+2))
		rec = append(rec, isfLen...)
		rec = append(rec, isf...)
		t.logger().Debug("DDM sending Get Past End Of File")
		t.DDMLastData = nil
	} else {
		rec = append(rec, data...)
		t.DDMLastData = rec
		t.logger().Debug("DDM sending Data for Get")
	}
	t.Send3270Data(rec)

	// Pre-read next chunk for parallel I/O
	if len(data) > 0 {
		t.DDMNextChunk()
	}
}

// processDDMInsert handles the DDM Insert request (D04711).
// For downloads, this is a notification that data will follow.
func (t *Terminal) processDDMInsert(sf []byte) {
	t.logger().Debug("DDM Insert request")
	if !t.DDMOpen {
		t.sendDDMError(0xD0, 0x47, 0x08, 0x60, 0x00)
		t.logger().Warn("DDM Insert unexpected: DDM not open")
	}
	// No ack sent — actual data comes in processDDMData.
}

// processDDMData handles the DDM Data request (D04704).
// For downloads, this contains data buffers from the host.
// Ported from Python _process_ddm_0xd04704.
// Note: sf has the 2-byte structured-field length prefix stripped, so sf[0:3] is D04704.
func (t *Terminal) processDDMData(sf []byte) {
	t.logger().Debug("DDM Data")
	if len(sf) < 9 {
		t.logger().Warn("DDM Data too short", "bytes", len(sf))
		return
	}
	if !t.DDMOpen {
		rec := []byte{0x88}
		isf := []byte{0xD0, 0x47, 0x08, 0x69, 0x04, 0x60, 0x00}
		isfLen := make([]byte, 2)
		binary.BigEndian.PutUint16(isfLen, clampUint16(len(isf)+2))
		rec = append(rec, isfLen...)
		rec = append(rec, isf...)
		t.Send3270Data(rec)
		t.logger().Warn("DDM Data unexpected: DDM not open")
		return
	}

	// Parse data (with 2-byte SF length stripped):
	// sf[3:5] = C080 (Data Not Compressed)
	// sf[5]   = 61   (Begin Data Code)
	// sf[6:8] = data length + 5 (big-endian)
	// sf[8:]  = actual data payload
	dataLen := int(binary.BigEndian.Uint16(sf[6:8]))
	if dataLen <= 5 {
		t.logger().Warn("DDM Data bad data length", "dataLen", dataLen)
		return
	}
	dataLen -= 5

	endIdx := 8 + dataLen
	if endIdx > len(sf) {
		endIdx = len(sf)
	}
	payload := sf[8:endIdx]
	t.logger().Debug("DDM received data", "bytes", len(payload))

	// Decode for MSG detection
	var textData string
	if t.DDMAscii {
		textData = string(payload)
	} else {
		textData = t.DecodeBytes(payload)
	}

	if !t.DDMData {
		// MSG record (completion/error message)
		t.logger().Debug("DDM MSG", "msg", textData)
		t.mu.Lock()
		t.DDMMsg = textData
		t.mu.Unlock()
	}

	t.DDMRecNum++

	// Send Data Acknowledgement with record number
	rec := []byte{0x88}
	isf := []byte{0xD0, 0x47, 0x05}
	isf = append(isf, 0x63, 0x06) // Record number header
	recNum := make([]byte, 4)
	binary.BigEndian.PutUint32(recNum, t.DDMRecNum)
	isf = append(isf, recNum...)
	isfLen := make([]byte, 2)
	binary.BigEndian.PutUint16(isfLen, clampUint16(len(isf)+2))
	rec = append(rec, isfLen...)
	rec = append(rec, isf...)
	t.logger().Debug("DDM sending Data Acknowledgement")
	t.Send3270Data(rec)

	if t.DDMData {
		// File content — write to file
		t.mu.Lock()
		f := t.DDMFile
		t.mu.Unlock()
		if f != nil {
			var writeData []byte
			if t.DDMAscii {
				// Text mode: CRLF → LF
				translated := make([]byte, 0, len(payload))
				for i := 0; i < len(payload); i++ {
					if payload[i] == '\r' && i+1 < len(payload) && payload[i+1] == '\n' {
						translated = append(translated, '\n')
						i++ // skip LF after CR
					} else {
						translated = append(translated, payload[i])
					}
				}
				writeData = translated
			} else {
				writeData = payload
			}
			n, err := f.Write(writeData)
			if err != nil {
				t.logger().Error("DDM file write error", "err", err)
			} else {
				t.logger().Debug("DDM wrote bytes to file", "bytes", n)
			}
		}
	} else {
		// MSG record — DDM transfer complete
		t.mu.Lock()
		t.DDMOpen = false
		t.mu.Unlock()
		t.logger().Debug("DDM closed (got MSG)")
		t.NotifyUpdate()
	}
}

// processDDMClose handles the DDM Close request (D04112).
func (t *Terminal) processDDMClose(sf []byte) {
	t.logger().Debug("DDM Close request")
	t.mu.Lock()
	t.DDMOpen = false
	f := t.DDMFile
	t.DDMFile = nil
	t.mu.Unlock()

	if f != nil {
		if err := f.Close(); err != nil {
			t.logger().Error("DDM file close error", "err", err)
		}
	}

	// Send Close Acknowledgement
	rec := []byte{0x88}
	isf := []byte{0xD0, 0x41, 0x09}
	isfLen := make([]byte, 2)
	binary.BigEndian.PutUint16(isfLen, clampUint16(len(isf)+2))
	rec = append(rec, isfLen...)
	rec = append(rec, isf...)
	t.logger().Debug("DDM sending Close Acknowledgement")
	t.Send3270Data(rec)
}

// sendDDMError sends a DDM error response.
func (t *Terminal) sendDDMError(d0, subcode, errType, ec1, ec2 byte) {
	rec := []byte{0x88}
	isf := []byte{d0, subcode, errType, 0x69, 0x04, ec1, ec2}
	isfLen := make([]byte, 2)
	binary.BigEndian.PutUint16(isfLen, clampUint16(len(isf)+2))
	rec = append(rec, isfLen...)
	rec = append(rec, isf...)
	t.Send3270Data(rec)
}

// DDMNextChunk reads the next chunk from the upload file and prepares
// it as a structured field for the next Get response.
// Ported from Python __next_get.
func (t *Terminal) DDMNextChunk() {
	t.DDMRecNum++

	// Build SF header:
	// D04605 = Data for Get
	// 6306   = Record Number header + 4-byte recnum
	// C080   = Data Not Compressed
	// 61     = Begin Data Code
	hdr := []byte{0xD0, 0x46, 0x05}
	hdr = append(hdr, 0x63, 0x06)
	recNum := make([]byte, 4)
	binary.BigEndian.PutUint32(recNum, t.DDMRecNum)
	hdr = append(hdr, recNum...)
	hdr = append(hdr, 0xC0, 0x80) // Not compressed
	hdr = append(hdr, 0x61)       // Begin data code

	// Max data: DDMLimIn - SF length (2) - header - data length field (2)
	maxData := t.DDMLimIn - 2 - len(hdr) - 2
	if maxData <= 0 {
		maxData = 256
	}

	if t.DDMFile == nil {
		t.DDMPendISF = nil
		return
	}

	buf := make([]byte, maxData)
	n, err := t.DDMFile.Read(buf)
	if n == 0 || err != nil {
		t.logger().Debug("DDM upload read complete", "bytes", n, "err", err)
		t.DDMPendISF = nil
		return
	}
	data := buf[:n]
	t.logger().Debug("DDM upload chunk", "record", t.DDMRecNum, "bytes", len(data))

	// Append data length (+5) and data
	dataLenField := make([]byte, 2)
	binary.BigEndian.PutUint16(dataLenField, clampUint16(len(data)+5))
	hdr = append(hdr, dataLenField...)
	hdr = append(hdr, data...)

	// Wrap in SF length prefix
	sfLen := make([]byte, 2)
	binary.BigEndian.PutUint16(sfLen, clampUint16(len(hdr)+2))
	t.DDMPendISF = append(sfLen, hdr...)
}
