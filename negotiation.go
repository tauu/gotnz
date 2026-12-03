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
)

const (
	IAC  = 255
	DONT = 254
	DO   = 253
	WONT = 252
	WILL = 251
	SB   = 250 // Subnegotiation Begin
	SE   = 240 // Subnegotiation End
	EOR  = 239 // End of Record

	OptTransmitBinary = 0
	OptTerminalType   = 24
	OptEndOfRecord    = 25
	OptTN3270E        = 40
	OptStartTLS       = 46
)

// TN3270E sub-commands
const (
	TN3270E_SEND        = 0x08
	TN3270E_DEVICE_TYPE = 0x02
	TN3270E_FUNCTIONS   = 0x03
	TN3270E_IS          = 0x04
	TN3270E_REQUEST     = 0x07
	TN3270E_CONNECT     = 0x01
)

// TN3270E data types
const (
	DT_3270_DATA  = 0x00
	DT_SCS_DATA   = 0x01
	DT_RESPONSE   = 0x02
	DT_BIND_IMAGE = 0x03
	DT_UNBIND     = 0x04
	DT_NVT_DATA   = 0x05
	DT_REQUEST    = 0x06
	DT_SSCP_LU    = 0x07
)

// TN3270E response flags
const (
	RF_NO_RESPONSE     = 0x00
	RF_ERROR_RESPONSE  = 0x01
	RF_ALWAYS_RESPONSE = 0x02
)

// TN3270EHeader represents a parsed TN3270E 5-byte header.
type TN3270EHeader struct {
	DataType     byte
	RequestFlag  byte
	ResponseFlag byte
	SeqNumber    uint16
}

// ── Option Tracking Helpers ──────────────────────────────────────────

// optContains returns true if opt is in the list.
func optContains(list []byte, opt byte) bool {
	for _, v := range list {
		if v == opt {
			return true
		}
	}
	return false
}

// optAdd adds opt to list if not already present, and removes it from other.
func optAdd(list *[]byte, other *[]byte, opt byte) {
	if !optContains(*list, opt) {
		*list = append(*list, opt)
	}
	// Remove from opposite list
	for i, v := range *other {
		if v == opt {
			*other = append((*other)[:i], (*other)[i+1:]...)
			break
		}
	}
}

// ── Telnet Option Name ───────────────────────────────────────────────

// TelnetOptName returns a human-readable name for a telnet option.
func TelnetOptName(opt byte) string {
	switch opt {
	case 0:
		return "TRANSMIT-BINARY"
	case 1:
		return "ECHO"
	case 3:
		return "SUPPRESS-GO-AHEAD"
	case 5:
		return "STATUS"
	case 6:
		return "TIMING-MARK"
	case 24:
		return "TERMINAL-TYPE"
	case 25:
		return "END-OF-RECORD"
	case 40:
		return "TN3270E"
	case 46:
		return "START-TLS"
	default:
		return ""
	}
}

// ── Send Helpers (with option tracking) ──────────────────────────────

// SendWill sends IAC WILL <opt> and tracks in LocalWill.
func (t *Terminal) SendWill(opt byte) {
	optAdd(&t.LocalWill, &t.LocalWont, opt)
	t.logger().Debug("o>> IAC WILL", "option", TelnetOptName(opt), "code", opt)
	if err := t.SendCommand([]byte{IAC, WILL, opt}); err != nil {
		t.logger().Error("failed to send IAC WILL", "option", TelnetOptName(opt), "err", err)
	}
}

// SendWont sends IAC WONT <opt> and tracks in LocalWont.
func (t *Terminal) SendWont(opt byte) {
	optAdd(&t.LocalWont, &t.LocalWill, opt)
	t.logger().Debug("o>> IAC WONT", "option", TelnetOptName(opt), "code", opt)
	if err := t.SendCommand([]byte{IAC, WONT, opt}); err != nil {
		t.logger().Error("failed to send IAC WONT", "option", TelnetOptName(opt), "err", err)
	}
}

// SendDo sends IAC DO <opt> and tracks in LocalDo.
// Also updates mode flags (BinaryRemote, EORMode).
func (t *Terminal) SendDo(opt byte) {
	if opt == OptTransmitBinary {
		t.BinaryRemote = true
	} else if opt == OptEndOfRecord {
		t.EORMode = true
	}
	optAdd(&t.LocalDo, &t.LocalDont, opt)
	t.logger().Debug("o>> IAC DO", "option", TelnetOptName(opt), "code", opt)
	if err := t.SendCommand([]byte{IAC, DO, opt}); err != nil {
		t.logger().Error("failed to send IAC DO", "option", TelnetOptName(opt), "err", err)
	}

	if t.OnConnectStateChange != nil {
		t.OnConnectStateChange()
	}
}

// SendDont sends IAC DONT <opt> and tracks in LocalDont.
func (t *Terminal) SendDont(opt byte) {
	if opt == OptTransmitBinary {
		t.BinaryRemote = false
	} else if opt == OptEndOfRecord {
		t.EORMode = false
	}
	optAdd(&t.LocalDont, &t.LocalDo, opt)
	t.logger().Debug("o>> IAC DONT", "option", TelnetOptName(opt), "code", opt)
	if err := t.SendCommand([]byte{IAC, DONT, opt}); err != nil {
		t.logger().Error("failed to send IAC DONT", "option", TelnetOptName(opt), "err", err)
	}

	if t.OnConnectStateChange != nil {
		t.OnConnectStateChange()
	}
}

// SendSub sends IAC SB <data> IAC SE with IAC escaping in the data.
func (t *Terminal) SendSub(data []byte) {
	var out []byte
	out = append(out, IAC, SB)
	for _, b := range data {
		out = append(out, b)
		if b == IAC {
			out = append(out, IAC)
		}
	}
	out = append(out, IAC, SE)
	if err := t.SendCommand(out); err != nil {
		t.logger().Error("failed to send IAC SB", "err", err)
	}
}

// ── Main Negotiation Processor ───────────────────────────────────────

// ProcessNegotiation processes a Telnet command sequence.
// Implements full option tracking to prevent duplicate responses.
func (t *Terminal) ProcessNegotiation(data []byte) {
	if len(data) < 2 {
		return
	}

	cmd := data[1]

	switch cmd {
	case DO:
		if len(data) < 3 {
			return
		}
		opt := data[2]
		t.logger().Debug("i<< IAC DO", "option", TelnetOptName(opt), "code", opt)

		// Track remote's request
		optAdd(&t.RemoteDo, &t.RemoteDont, opt)

		switch opt {
		case OptTN3270E:
			if t.UseTN3270E {
				if !optContains(t.LocalWill, opt) {
					t.SendWill(opt)
				}
			} else {
				t.SendWont(opt)
			}

		case OptTransmitBinary:
			if !optContains(t.LocalWill, opt) {
				t.SendWill(opt)
			}

		case OptTerminalType:
			if !optContains(t.LocalWill, opt) {
				t.SendWill(opt)
			}

		case OptEndOfRecord:
			if !optContains(t.LocalWill, opt) {
				t.SendWill(opt)
			}
			// Also send DO EOR to request it from the host
			if !optContains(t.LocalDo, opt) {
				t.SendDo(opt)
			}
			t.TN3270Mode = true

		case OptStartTLS:
			// StartTLS not implemented — decline
			t.SendWont(opt)

		default:
			t.SendWont(opt)
		}

	case DONT:
		if len(data) < 3 {
			return
		}
		opt := data[2]
		t.logger().Debug("i<< IAC DONT", "option", TelnetOptName(opt), "code", opt)

		optAdd(&t.RemoteDont, &t.RemoteDo, opt)

		// Per RFC, if not TRANSMIT-BINARY or EOR, respond with WONT
		if opt != OptTransmitBinary && opt != OptEndOfRecord {
			if !optContains(t.LocalWont, opt) {
				t.SendWont(opt)
			}
		}

	case WILL:
		if len(data) < 3 {
			return
		}
		opt := data[2]
		t.logger().Debug("i<< IAC WILL", "option", TelnetOptName(opt), "code", opt)

		optAdd(&t.RemoteWill, &t.RemoteWont, opt)

		switch opt {
		case OptTransmitBinary:
			if !t.BinaryRemote {
				t.SendDo(opt)
			}
		case OptEndOfRecord:
			// Already handled via DO path
		}

	case WONT:
		if len(data) < 3 {
			return
		}
		opt := data[2]
		t.logger().Debug("i<< IAC WONT", "option", TelnetOptName(opt), "code", opt)

		optAdd(&t.RemoteWont, &t.RemoteWill, opt)

	case SB:
		t.processSubnegotiation(data)

	default:
		if cmd >= 241 && cmd <= 249 {
			t.logger().Debug("i<< IAC command", "cmd", cmd)
		} else {
			t.logger().Warn("i<< unknown IAC command", "cmd", cmd)
		}
	}
}

// processSubnegotiation handles IAC SB ... IAC SE sequences.
func (t *Terminal) processSubnegotiation(data []byte) {
	if len(data) < 3 {
		return
	}
	opt := data[2]

	// Extract payload between SB <opt> and IAC SE
	var payload []byte
	if len(data) > 4 && data[len(data)-2] == IAC && data[len(data)-1] == SE {
		payload = data[3 : len(data)-2]
	} else {
		payload = data[3:]
	}

	switch opt {
	case OptTerminalType:
		t.processSBTerminalType(payload)
	case OptTN3270E:
		t.processSBTN3270E(payload)
	default:
		t.logger().Warn("unhandled IAC SB", "option", opt)
	}
}

// processSBTerminalType handles Terminal-Type subnegotiation.
func (t *Terminal) processSBTerminalType(payload []byte) {
	if len(payload) < 1 {
		return
	}
	if payload[0] == 1 { // SEND
		t.logger().Debug("i<< TERMINAL-TYPE SEND")
		termType := t.TerminalType
		if t.LUName != "" {
			termType = termType + "@" + t.LUName
		}
		t.logger().Debug("o>> TERMINAL-TYPE IS", "terminalType", termType)
		// Use SendSub for proper IAC escaping
		subData := append([]byte{OptTerminalType, 0x00}, []byte(termType)...)
		t.SendSub(subData)
	}
}

func tn3270eRejectReasonName(code byte) string {
	switch code {
	case 0:
		return "CONN-PARTNER"
	case 1:
		return "DEVICE-IN-USE"
	case 2:
		return "INV-ASSOCIATE"
	case 3:
		return "INV-DEVICE-NAME"
	case 4:
		return "INV-DEVICE-TYPE"
	case 5:
		return "TYPE-NAME-ERROR"
	case 6:
		return "UNKNOWN-ERROR"
	case 7:
		return "UNSUPPORTED-REQ"
	default:
		return fmt.Sprintf("%d", code)
	}
}

func tn3270eFunctionNames(funs []byte) []string {
	var names []string
	for _, f := range funs {
		switch f {
		case 0x00:
			names = append(names, "BIND-IMAGE")
		case 0x01:
			names = append(names, "DATA-STREAM-CTL")
		case 0x02:
			names = append(names, "RESPONSES")
		case 0x03:
			names = append(names, "SCS-CTL-CODES")
		case 0x04:
			names = append(names, "SYSREQ")
		default:
			names = append(names, fmt.Sprintf("0x%02x", f))
		}
	}
	return names
}

// processSBTN3270E handles TN3270E subnegotiation.
func (t *Terminal) processSBTN3270E(payload []byte) {
	if len(payload) < 1 {
		return
	}

	subCmd := payload[0]

	switch {
	case subCmd == TN3270E_SEND && len(payload) >= 2 && payload[1] == TN3270E_DEVICE_TYPE:
		t.logger().Debug("i<< TN3270E SEND DEVICE-TYPE")
		subData := []byte{OptTN3270E, TN3270E_DEVICE_TYPE, TN3270E_REQUEST}
		subData = append(subData, []byte(t.TerminalType)...)
		if t.LUName != "" {
			subData = append(subData, TN3270E_CONNECT)
			subData = append(subData, []byte(t.LUName)...)
			t.logger().Debug("o>> TN3270E DEVICE-TYPE REQUEST", "terminalType", t.TerminalType, "luName", t.LUName)
		} else {
			t.logger().Debug("o>> TN3270E DEVICE-TYPE REQUEST", "terminalType", t.TerminalType)
		}
		t.SendSub(subData)

	case subCmd == TN3270E_DEVICE_TYPE && len(payload) >= 3 && payload[1] == 0x06 && payload[2] == 0x05:
		// DEVICE-TYPE REJECT REASON <code>
		reason := "unknown"
		if len(payload) > 3 {
			reason = tn3270eRejectReasonName(payload[3])
		}
		t.logger().Error("i<< TN3270E DEVICE-TYPE REJECT", "reason", reason)
		t.Shutdown()

	case subCmd == TN3270E_DEVICE_TYPE && len(payload) >= 2 && payload[1] == TN3270E_IS:
		dtData := payload[2:]
		connectIdx := -1
		for i, b := range dtData {
			if b == TN3270E_CONNECT {
				connectIdx = i
				break
			}
		}

		var deviceType, deviceName string
		if connectIdx >= 0 {
			deviceType = string(dtData[:connectIdx])
			deviceName = string(dtData[connectIdx+1:])
		} else {
			deviceType = string(dtData)
		}
		t.logger().Debug("i<< TN3270E DEVICE-TYPE IS", "deviceType", deviceType, "deviceName", deviceName)
		if deviceName != "" {
			t.LUName = deviceName
		}

		// Request FUNCTIONS (RESPONSES)
		subData := []byte{OptTN3270E, TN3270E_FUNCTIONS, TN3270E_REQUEST, 0x02}
		t.logger().Debug("o>> TN3270E FUNCTIONS REQUEST", "functions", []string{"RESPONSES"})
		t.SendSub(subData)

		// Set mode flags
		t.BinaryLocal = true
		t.BinaryRemote = true
		t.EORMode = true
		t.TN3270EActive = true
		t.TN3270Mode = true

		if t.OnConnectStateChange != nil {
			t.OnConnectStateChange()
		}

	case subCmd == TN3270E_FUNCTIONS && len(payload) >= 2 && payload[1] == TN3270E_IS:
		functions := payload[2:]
		for _, f := range functions {
			if f == 0x02 {
				t.TN3270EResponses = true
			}
		}
		t.logger().Debug("i<< TN3270E FUNCTIONS IS", "functions", tn3270eFunctionNames(functions))

	case subCmd == TN3270E_FUNCTIONS && len(payload) >= 2 && payload[1] == TN3270E_REQUEST:
		// RFC 2355: host-initiated FUNCTIONS REQUEST
		requested := payload[2:]
		t.logger().Debug("i<< TN3270E FUNCTIONS REQUEST", "functions", tn3270eFunctionNames(requested))
		var common []byte
		allSupported := true
		seenResponses := false
		for _, f := range requested {
			if f == 0x02 { // RESPONSES
				if !seenResponses {
					common = append(common, f)
					seenResponses = true
				}
			} else {
				allSupported = false
			}
		}
		if allSupported {
			t.TN3270EResponses = seenResponses
			subData := append([]byte{OptTN3270E, TN3270E_FUNCTIONS, TN3270E_IS}, common...)
			t.logger().Debug("o>> TN3270E FUNCTIONS IS", "functions", tn3270eFunctionNames(common))
			t.SendSub(subData)
		} else {
			subData := append([]byte{OptTN3270E, TN3270E_FUNCTIONS, TN3270E_REQUEST}, common...)
			t.logger().Debug("o>> TN3270E FUNCTIONS REQUEST", "functions", tn3270eFunctionNames(common))
			t.SendSub(subData)
		}

	default:
		t.logger().Warn("unhandled TN3270E SB", "subcmd", fmt.Sprintf("0x%02x", subCmd), "payload", fmt.Sprintf("%x", payload))
	}
}

// ── TN3270E Header Parsing ───────────────────────────────────────────

// ParseTN3270EHeader extracts header fields from a 5-byte TN3270E header.
func ParseTN3270EHeader(data []byte) TN3270EHeader {
	if len(data) < 5 {
		return TN3270EHeader{}
	}
	return TN3270EHeader{
		DataType:     data[0],
		RequestFlag:  data[1],
		ResponseFlag: data[2],
		SeqNumber:    binary.BigEndian.Uint16(data[3:5]),
	}
}

// BuildTN3270EResponse builds a TN3270E RESPONSE record for a given sequence number.
func BuildTN3270EResponse(seqNumber uint16, success bool) []byte {
	resp := make([]byte, 6)
	resp[0] = DT_RESPONSE // Data-Type = RESPONSE
	resp[1] = 0x00        // Request-Flag = 0
	if success {
		resp[2] = 0x00 // Positive response
	} else {
		resp[2] = 0x01 // Negative response
	}
	binary.BigEndian.PutUint16(resp[3:5], seqNumber)
	resp[5] = 0x00 // Device End (success indicator)
	return resp
}

// ── SendCommand ──────────────────────────────────────────────────────

// SendCommand sends a raw byte sequence over the connection.
func (t *Terminal) SendCommand(cmd []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.Conn == nil {
		return nil
	}

	_, err := t.Conn.Write(cmd)
	if err == nil {
		t.BytesSent += len(cmd)
	}
	return err
}
