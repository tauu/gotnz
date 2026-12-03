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

package tnz

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEncodingRoundTrip(t *testing.T) {
	term := NewTerminal("enc")
	if got := term.GetEncoding(); got != "cp037" {
		t.Fatalf("default encoding = %q, want cp037", got)
	}

	for _, name := range []string{"cp037", "cp1047", "cp1140"} {
		if err := term.SetEncoding(name); err != nil {
			t.Fatalf("SetEncoding(%q) error: %v", name, err)
		}
		if got := term.GetEncoding(); got != name {
			t.Errorf("GetEncoding() = %q, want %q", got, name)
		}
		sample := "HELLO 3270 world 0123456789"
		ebc, n := term.activeCodePage().Encode(sample)
		if n != len(sample) {
			t.Errorf("%s: encoded %d runes, want %d", name, n, len(sample))
		}
		if decoded := term.DecodeBytes(ebc); decoded != sample {
			t.Errorf("%s: DecodeBytes = %q, want %q", name, decoded, sample)
		}
	}

	if err := term.SetEncoding("invalid-cp"); err == nil {
		t.Error("SetEncoding(invalid-cp) = nil, want error")
	}
}

func TestKeyboardLockAndAIDKeys(t *testing.T) {
	term := NewTerminal("keys")
	var sent [][]byte
	term.OnSendRaw = func(b []byte) error {
		sent = append(sent, b)
		return nil
	}

	// Out-of-range PF and PA keys must fail
	if err := term.PF(0); err == nil {
		t.Error("PF(0) = nil, want error")
	}
	if err := term.PF(25); err == nil {
		t.Error("PF(25) = nil, want error")
	}
	if err := term.PA(0); err == nil {
		t.Error("PA(0) = nil, want error")
	}
	if err := term.PA(4); err == nil {
		t.Error("PA(4) = nil, want error")
	}

	// Valid PF1 sends AID 0xF1 and locks keyboard
	if err := term.PF(1); err != nil {
		t.Fatalf("PF(1) error: %v", err)
	}
	if !term.IsKeyboardLocked() {
		t.Error("expected keyboard to be locked after PF(1)")
	}
	if len(sent) != 1 || sent[0][0] != 0xF1 {
		t.Errorf("PF(1) sent %x, want AID 0xf1", sent)
	}

	// Further validated input is rejected while locked
	if err := term.KeyDataValidated("ABC"); err != ErrKeyboardLocked {
		t.Errorf("KeyDataValidated while locked = %v, want ErrKeyboardLocked", err)
	}
	if err := term.Clear(); err != ErrKeyboardLocked {
		t.Errorf("Clear while locked = %v, want ErrKeyboardLocked", err)
	}

	// RestoreKeyboard unlocks
	term.RestoreKeyboard()
	if term.IsKeyboardLocked() {
		t.Error("expected keyboard to be unlocked after RestoreKeyboard")
	}
	if err := term.PA(2); err != nil {
		t.Fatalf("PA(2) error: %v", err)
	}
	if len(sent) != 2 || sent[1][0] != 0x6E {
		t.Errorf("PA(2) sent %x, want AID 0x6e", sent[1])
	}
}

func TestTelnetAndTN3270ENegotiation(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	term := NewTerminal("neg")
	term.Conn = client
	term.UseTN3270E = true
	term.LUName = "LU001"

	// Drain server side in background
	received := make(chan []byte, 16)
	go func() {
		buf := make([]byte, 1024)
		for {
			n, err := server.Read(buf)
			if n > 0 {
				cp := make([]byte, n)
				copy(cp, buf[:n])
				received <- cp
			}
			if err != nil {
				close(received)
				return
			}
		}
	}()

	// Host sends IAC DO TN3270E -> client should reply IAC WILL TN3270E
	term.ProcessNegotiation([]byte{IAC, DO, OptTN3270E})
	got := <-received
	if !bytes.Equal(got, []byte{IAC, WILL, OptTN3270E}) {
		t.Errorf("DO TN3270E reply = %x, want %x", got, []byte{IAC, WILL, OptTN3270E})
	}

	// Host sends TN3270E SEND DEVICE-TYPE -> client requests IBM-DYNAMIC CONNECT LU001
	term.ProcessNegotiation([]byte{IAC, SB, OptTN3270E, TN3270E_SEND, TN3270E_DEVICE_TYPE, IAC, SE})
	got = <-received
	if !bytes.Contains(got, []byte("IBM-DYNAMIC")) || !bytes.Contains(got, []byte("LU001")) {
		t.Errorf("DEVICE-TYPE REQUEST missing model/LU: %x", got)
	}

	// Host confirms DEVICE-TYPE IS IBM-DYNAMIC CONNECT LU001 -> client activates TN3270E
	var isResp []byte
	isResp = append(isResp, IAC, SB, OptTN3270E, TN3270E_DEVICE_TYPE, TN3270E_IS)
	isResp = append(isResp, []byte("IBM-DYNAMIC")...)
	isResp = append(isResp, TN3270E_CONNECT)
	isResp = append(isResp, []byte("LU001")...)
	isResp = append(isResp, IAC, SE)
	term.ProcessNegotiation(isResp)
	<-received // FUNCTIONS REQUEST

	if !term.TN3270EActive || !term.TN3270Mode || !term.EORMode {
		t.Errorf("expected TN3270EActive=%v TN3270Mode=%v EORMode=%v to all be true",
			term.TN3270EActive, term.TN3270Mode, term.EORMode)
	}

	// ParseTN3270EHeader check
	hdr := ParseTN3270EHeader([]byte{DT_3270_DATA, 0x00, RF_ALWAYS_RESPONSE, 0x00, 0x2A})
	if hdr.DataType != DT_3270_DATA || hdr.ResponseFlag != RF_ALWAYS_RESPONSE || hdr.SeqNumber != 42 {
		t.Errorf("unexpected TN3270EHeader: %+v", hdr)
	}
}

func TestWSFQueryReplyAndOnSendRaw(t *testing.T) {
	term := NewTerminal("wsf")
	var sent [][]byte
	term.OnSendRaw = func(b []byte) error {
		sent = append(sent, b)
		return nil
	}

	// WSF (0xF3) + 2-byte length (0x0005) + Read Partition (0x01) + PID (0xFF) + Query (0x02)
	wsf := []byte{0xF3, 0x00, 0x05, 0x01, 0xFF, 0x02}
	if err := term.Process3270DS(wsf); err != nil {
		t.Fatalf("Process3270DS(WSF Query) error: %v", err)
	}
	if len(sent) != 1 {
		t.Fatalf("expected 1 Query Reply frame, got %d", len(sent))
	}
	if sent[0][0] != 0x88 {
		t.Errorf("Query Reply AID = 0x%02x, want 0x88", sent[0][0])
	}
	if term.BytesSent != len(sent[0]) {
		t.Errorf("BytesSent = %d, want %d", term.BytesSent, len(sent[0]))
	}
}

func TestSlogLoggerIntegration(t *testing.T) {
	// Default nil logger must not panic
	term := NewTerminal("log-nil")
	if err := term.SetEncoding("cp1047"); err != nil {
		t.Fatalf("SetEncoding error: %v", err)
	}

	// Custom slog.Logger captures structured log output
	var buf bytes.Buffer
	term.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{
		Level: slog.LevelDebug,
	}))
	if err := term.SetEncoding("cp037"); err != nil {
		t.Fatalf("SetEncoding error: %v", err)
	}
	if !strings.Contains(buf.String(), "encoding set") || !strings.Contains(buf.String(), "cp037") {
		t.Errorf("expected structured log entry for encoding set, got %q", buf.String())
	}
}

func FuzzProcess3270DS(f *testing.F) {
	f.Add([]byte{0xF5, 0xC3, 0x11, 0x40, 0x40, 0x1D, 0x20, 0xC1})
	f.Add([]byte{0xF3, 0x00, 0x05, 0x01, 0xFF, 0x02})
	f.Add([]byte{0xF1, 0xC2, 0x3C, 0x40, 0x4A, 0x60})
	f.Fuzz(func(t *testing.T, data []byte) {
		term := NewTerminal("fuzz")
		term.OnSendRaw = func([]byte) error { return nil }
		_ = term.Process3270DS(data)
	})
}

func FuzzProcessNegotiation(f *testing.F) {
	f.Add([]byte{IAC, DO, OptTN3270E})
	f.Add([]byte{IAC, SB, OptTerminalType, 0x01, IAC, SE})
	f.Add([]byte{IAC, SB, OptTN3270E, TN3270E_SEND, TN3270E_DEVICE_TYPE, IAC, SE})
	f.Fuzz(func(t *testing.T, data []byte) {
		term := NewTerminal("fuzz")
		term.ProcessNegotiation(data)
	})
}

func TestConnectionPipeAndFraming(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()

	term := NewTerminal("pipe")
	term.Conn = client
	term.InitWait()
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		term.readLoop()
	}()

	if peer := term.GetPeerName(); peer == "" {
		t.Error("expected non-empty GetPeerName")
	}

	// Send EW + WCC(0xC3) + SBA(0) + SF(0x20) + "HI" (CP037: 0xC8 0xC9) + IAC EOR
	frame := []byte{0xF5, 0xC3, 0x11, 0x40, 0x40, 0x1D, 0x20, 0xC8, 0xC9, IAC, EOR}
	if _, err := server.Write(frame); err != nil {
		t.Fatalf("server.Write error: %v", err)
	}

	if err := term.WaitForString("HI", 2*time.Second); err != nil {
		t.Fatalf("WaitForString(HI) error: %v", err)
	}
	if !strings.Contains(term.ScreenString(true), "HI") {
		t.Errorf("ScreenString missing HI: %q", term.ScreenString(true))
	}

	term.Shutdown()
	<-readDone
	if !term.SesLost {
		t.Error("expected SesLost=true after Shutdown")
	}
}

func TestWaitPrimitives(t *testing.T) {
	term := NewTerminal("wait")
	term.KeyboardLocked = true

	// Timeout when keyboard remains locked
	if err := term.WaitUnlock(20 * time.Millisecond); err != ErrTimeout {
		t.Errorf("WaitUnlock timeout = %v, want ErrTimeout", err)
	}

	// Unlock from another goroutine
	go func() {
		time.Sleep(15 * time.Millisecond)
		term.RestoreKeyboard()
	}()
	if err := term.WaitUnlock(500 * time.Millisecond); err != nil {
		t.Errorf("WaitUnlock error: %v", err)
	}

	// WaitCursor success & timeout
	term.SetCursorPosition(3, 5)
	if err := term.WaitCursor(3, 5, 100*time.Millisecond); err != nil {
		t.Errorf("WaitCursor(3,5) error: %v", err)
	}
	if err := term.WaitCursor(10, 10, 20*time.Millisecond); err != ErrTimeout {
		t.Errorf("WaitCursor timeout = %v, want ErrTimeout", err)
	}
}

func TestRenderingAndFieldHelpers(t *testing.T) {
	term := NewTerminal("render")
	// Build a screen with protected label + unprotected intensified field + detectable field
	ds := []byte{
		0xF5, 0xC3,
		0x11, 0x40, 0x40, 0x29, 0x02, 0xC0, 0x20, 0x42, 0xF2, 0xC8, 0xC9, // Red protected "HI"
		0x11, 0x40, 0x45, 0x1D, 0x08, 0xC1, 0xC2, // Intensified unprotected "AB"
		0x11, 0x40, 0x4A, 0x1D, 0x20,
	}
	if err := term.Process3270DS(ds); err != nil {
		t.Fatalf("Process3270DS error: %v", err)
	}

	fields := term.Fields()
	if len(fields) != 3 {
		t.Fatalf("len(Fields) = %d, want 3", len(fields))
	}
	if !IsProtectedAttr(fields[0].Attribute) || !IsIntensifiedAttr(fields[1].Attribute) {
		t.Errorf("unexpected field attrs: %+v", fields)
	}
	if !IsDisplayableAttr(0x00) || IsDisplayableAttr(0x0C) {
		t.Error("IsDisplayableAttr mismatch")
	}
	if !IsNumericAttr(0x10) || !IsModifiedAttr(0x01) || !IsNormalAttr(0x00) || !IsDetectableAttr(0x04) {
		t.Error("field attribute helper mismatch")
	}
	if FavRepr(0x21) == "" {
		t.Error("expected non-empty FavRepr")
	}
	if _, ok := Color3270ToANSI(0xF2); !ok {
		t.Error("Color3270ToANSI(0xF2) = false, want true")
	}
	if FieldAttrToColor(0x20) == 0 && FieldAttrToColor(0x08) == 0 {
		t.Error("expected non-zero FieldAttrToColor")
	}
	if HighlightName(0xF4) == "" {
		t.Error("expected non-empty HighlightName")
	}

	cells := term.GetScreenCells()
	if len(cells) != term.BufferSize {
		t.Errorf("len(GetScreenCells) = %d, want %d", len(cells), term.BufferSize)
	}
	if addrs := term.CharAddrs(); len(addrs) == 0 {
		t.Error("expected non-empty CharAddrs")
	}
}

func wrapWSFForTest(sfBody []byte) []byte {
	out := make([]byte, 3+len(sfBody))
	out[0] = 0xF3
	binary.BigEndian.PutUint16(out[1:3], clampUint16(len(sfBody)+2))
	copy(out[3:], sfBody)
	return out
}

func makeDDMOpenSF(upload bool, ftName string) []byte {
	sf := make([]byte, 33)
	copy(sf[0:3], []byte{0xD0, 0x00, 0x12})
	if upload {
		sf[12] = 1
	}
	sf[24] = 3
	copy(sf[26:33], []byte(ftName))
	return sf
}

func makeDDMDataSF(payload []byte) []byte {
	sf := append([]byte{0xD0, 0x47, 0x04, 0xC0, 0x80, 0x61},
		byte((len(payload)+5)>>8), byte(len(payload)+5))
	return append(sf, payload...)
}

func TestFileTransferGetAndPutMockDDM(t *testing.T) {
	dir := t.TempDir()

	// --- Test GetFile (download) ---
	downloadPath := filepath.Join(dir, "downloaded.txt")
	term := NewTerminal("ft-get")
	term.OnSendRaw = func(b []byte) error {
		// When client sends Enter with IND$FILE GET, drive DDM download sequence asynchronously
		if len(b) > 0 && b[0] == 0x7D {
			go func() {
				_ = term.Process3270DS(wrapWSFForTest(makeDDMOpenSF(false, "FT:DATA")))
				_ = term.Process3270DS(wrapWSFForTest(makeDDMDataSF([]byte("hello from host\n"))))
				_ = term.Process3270DS(wrapWSFForTest([]byte{0xD0, 0x41, 0x12}))
				_ = term.Process3270DS(wrapWSFForTest(makeDDMOpenSF(false, "FT:MSG ")))
				_ = term.Process3270DS(wrapWSFForTest(makeDDMDataSF([]byte("TRANS03 File transfer complete"))))
			}()
		}
		return nil
	}

	if err := term.GetFile("TEST.DATA ASCII CRLF", downloadPath, true); err != nil {
		t.Fatalf("GetFile error: %v", err)
	}
	got, err := os.ReadFile(downloadPath)
	if err != nil {
		t.Fatalf("ReadFile error: %v", err)
	}
	if string(got) != "hello from host\n" {
		t.Errorf("downloaded content = %q, want %q", string(got), "hello from host\n")
	}

	// --- Test PutFile (upload) ---
	uploadPath := filepath.Join(dir, "upload.txt")
	if err := os.WriteFile(uploadPath, []byte("upload payload"), 0600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	termPut := NewTerminal("ft-put")
	var uploadedChunks int
	termPut.OnSendRaw = func(b []byte) error {
		if len(b) > 0 && b[0] == 0x7D {
			go func() {
				_ = termPut.Process3270DS(wrapWSFForTest(makeDDMOpenSF(true, "FT:DATA")))
				// Request two Get chunks (first has data, second hits EOF)
				_ = termPut.Process3270DS(wrapWSFForTest([]byte{0xD0, 0x46, 0x11}))
				_ = termPut.Process3270DS(wrapWSFForTest([]byte{0xD0, 0x46, 0x11}))
				_ = termPut.Process3270DS(wrapWSFForTest([]byte{0xD0, 0x41, 0x12}))
				_ = termPut.Process3270DS(wrapWSFForTest(makeDDMOpenSF(false, "FT:MSG ")))
				_ = termPut.Process3270DS(wrapWSFForTest(makeDDMDataSF([]byte("TRANS03 File transfer complete"))))
			}()
		} else if len(b) >= 6 && b[0] == 0x88 && b[3] == 0xD0 && b[4] == 0x46 && b[5] == 0x05 {
			uploadedChunks++
		}
		return nil
	}

	if err := termPut.PutFile(uploadPath, "TEST.DATA", true); err != nil {
		t.Fatalf("PutFile error: %v", err)
	}
	if uploadedChunks != 1 {
		t.Errorf("uploadedChunks = %d, want 1", uploadedChunks)
	}
}

func TestTN3270EDataStreamAndBindImage(t *testing.T) {
	term := NewTerminal("tn3270e-ds")
	term.TN3270EActive = true
	var sent [][]byte
	term.OnSendRaw = func(b []byte) error {
		sent = append(sent, b)
		return nil
	}

	// 1. DT_3270_DATA with RF_ALWAYS_RESPONSE -> triggers BuildTN3270EResponse
	rec := []byte{
		DT_3270_DATA, 0x00, RF_ALWAYS_RESPONSE, 0x00, 0x07,
		0xF5, 0xC3, 0x11, 0x40, 0x40, 0x1D, 0x20, 0xC8, 0xC9,
	}
	if err := term.Process3270DS(rec); err != nil {
		t.Fatalf("Process3270DS(DT_3270_DATA) error: %v", err)
	}
	if len(sent) != 1 || sent[0][0] != DT_RESPONSE || sent[0][4] != 0x07 {
		t.Errorf("expected TN3270E RESPONSE seq=7, got %x", sent)
	}

	// 2. DT_BIND_IMAGE with alt=43x80, def=24x80
	bindPayload := make([]byte, 29) // 5-byte TN3270E hdr + 24-byte BIND
	bindPayload[0] = DT_BIND_IMAGE
	bindPayload[5+20] = 43
	bindPayload[5+21] = 80
	bindPayload[5+22] = 24
	bindPayload[5+23] = 80
	if err := term.Process3270DS(bindPayload); err != nil {
		t.Fatalf("Process3270DS(BIND-IMAGE) error: %v", err)
	}
	if term.AltMaxRow != 43 || term.AltMaxCol != 80 || term.MaxRow != 24 || term.MaxCol != 80 {
		t.Errorf("BIND image sizes = def %dx%d alt %dx%d, want 24x80 / 43x80",
			term.MaxRow, term.MaxCol, term.AltMaxRow, term.AltMaxCol)
	}

	// 3. DT_RESPONSE, DT_UNBIND, DT_SSCP_LU, and short record
	for _, frame := range [][]byte{
		{DT_RESPONSE, 0x00, 0x00, 0x00, 0x07},
		{DT_UNBIND, 0x00, 0x00, 0x00, 0x08},
		{DT_SSCP_LU, 0x00, 0x00, 0x00, 0x09, 0xF5, 0xC3},
		{0x00, 0x01}, // too short
	} {
		if err := term.Process3270DS(frame); err != nil {
			t.Errorf("Process3270DS(%x) error: %v", frame, err)
		}
	}

	// BuildTN3270EResponse negative response check
	neg := BuildTN3270EResponse(9, false)
	if len(neg) != 6 || neg[0] != DT_RESPONSE || neg[2] != 0x01 {
		t.Errorf("unexpected negative response: %x", neg)
	}
}

func TestTelnetClassicNegotiationAndWireFraming(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	term := NewTerminal("telnet-wire")
	term.Conn = client
	term.UseTN3270E = false

	received := make(chan []byte, 32)
	go func() {
		buf := make([]byte, 1024)
		for {
			n, err := server.Read(buf)
			if n > 0 {
				cp := make([]byte, n)
				copy(cp, buf[:n])
				received <- cp
			}
			if err != nil {
				close(received)
				return
			}
		}
	}()

	// Host offers DO TERMINAL-TYPE -> client replies WILL TERMINAL-TYPE
	term.ProcessNegotiation([]byte{IAC, DO, OptTerminalType})
	if got := <-received; !bytes.Equal(got, []byte{IAC, WILL, OptTerminalType}) {
		t.Errorf("DO TTYPE reply = %x", got)
	}

	// Host sends SB TERMINAL-TYPE SEND -> client sends SB TERMINAL-TYPE IS IBM-DYNAMIC
	term.ProcessNegotiation([]byte{IAC, SB, OptTerminalType, 0x01, IAC, SE})
	if got := <-received; !bytes.Contains(got, []byte("IBM-DYNAMIC")) {
		t.Errorf("TERMINAL-TYPE IS missing model: %x", got)
	}

	// Host sends DO EOR -> client sends WILL EOR and DO EOR, activating TN3270Mode
	term.ProcessNegotiation([]byte{IAC, DO, OptEndOfRecord})
	<-received // WILL EOR
	<-received // DO EOR
	if !term.IsTN3270() || term.IsTN3270E() {
		t.Errorf("expected IsTN3270=true IsTN3270E=false, got %v/%v", term.IsTN3270(), term.IsTN3270E())
	}

	// Host sends WILL TRANSMIT-BINARY -> client replies DO TRANSMIT-BINARY
	term.ProcessNegotiation([]byte{IAC, WILL, OptTransmitBinary})
	if got := <-received; !bytes.Equal(got, []byte{IAC, DO, OptTransmitBinary}) {
		t.Errorf("WILL BINARY reply = %x", got)
	}

	// Host sends DONT StartTLS and WONT TN3270E
	term.ProcessNegotiation([]byte{IAC, DONT, OptStartTLS})
	<-received // WONT StartTLS
	term.ProcessNegotiation([]byte{IAC, WONT, OptTN3270E})
	term.SendDont(OptTransmitBinary)
	<-received

	// TN3270E FUNCTIONS IS parsing
	term.ProcessNegotiation([]byte{IAC, SB, OptTN3270E, TN3270E_FUNCTIONS, TN3270E_IS, 0x00, 0x01, 0x02, 0x03, 0x04, IAC, SE})
	if !term.TN3270EResponses {
		t.Error("expected TN3270EResponses=true")
	}

	// Attn in non-TN3270E (BRK) and TN3270E (IP)
	if err := term.Attn(); err != nil {
		t.Fatalf("Attn(TN3270) error: %v", err)
	}
	if got := <-received; !bytes.Equal(got, []byte{IAC, 243}) {
		t.Errorf("Attn(TN3270) = %x, want fff3", got)
	}
	term.TN3270EActive = true
	if err := term.Attn(); err != nil {
		t.Fatalf("Attn(TN3270E) error: %v", err)
	}
	if got := <-received; !bytes.Equal(got, []byte{IAC, 244}) {
		t.Errorf("Attn(TN3270E) = %x, want fff4", got)
	}

	// Send3270Data over wire with IAC (0xFF) escaping + TN3270E header + IAC EOR
	term.Send3270Data([]byte{0x7D, 0xFF, 0x40})
	wire := <-received
	if !bytes.HasSuffix(wire, []byte{IAC, EOR}) || !bytes.Contains(wire, []byte{0xFF, 0xFF}) {
		t.Errorf("Send3270Data wire framing missing IAC escape or EOR: %x", wire)
	}

	// processIncoming with mixed Telnet DO + SB TERMINAL-TYPE + IAC IAC unescaping + IAC EOR
	term.TN3270EActive = false
	mixed := []byte{
		IAC, DO, OptEndOfRecord,
		IAC, SB, OptTerminalType, 0x01, IAC, SE,
		0xF5, 0xC3, 0x11, 0x40, 0x40, 0x1D, 0x20, 0xFF, 0xFF, IAC, EOR,
	}
	term.processIncoming(mixed)
	<-received // TERMINAL-TYPE IS reply
	if term.PlaneDC[1] != 0xFF {
		t.Errorf("expected unescaped 0xFF at PlaneDC[1], got 0x%02x", term.PlaneDC[1])
	}

	// TelnetOptName coverage
	for _, opt := range []byte{OptTransmitBinary, OptTerminalType, OptEndOfRecord, OptTN3270E, OptStartTLS} {
		if TelnetOptName(opt) == "" {
			t.Errorf("TelnetOptName(%d) returned empty", opt)
		}
	}
	_ = TelnetOptName(99)
}

func TestFieldValidationSelectorPenAndEncodingHelpers(t *testing.T) {
	term := NewTerminal("fields")
	var sent [][]byte
	term.OnSendRaw = func(b []byte) error {
		sent = append(sent, b)
		return nil
	}

	// Screen layout:
	//   0: SF protected (0x20) + "LBL"
	//   5: SF numeric unprotected (0x10) (positions 6..11)
	//  12: SF detectable protected (0x24) + "?SEL"
	//  20: SF protected (0x20)
	ds := []byte{
		0xF5, 0xC3,
		0x11, 0x40, 0x40, 0x1D, 0x20, 0xD3, 0xC2, 0xD3,
		0x11, 0x40, 0x45, 0x1D, 0x10,
		0x11, 0x40, 0x4C, 0x1D, 0x24, 0x6F, 0xE2, 0xC5, 0xD3,
		0x11, 0x40, 0x54, 0x1D, 0x20,
	}
	if err := term.Process3270DS(ds); err != nil {
		t.Fatalf("Process3270DS error: %v", err)
	}

	// Fresh terminal has no protected fields; after loading screen, IsUnprotected() is false
	if !NewTerminal("unprot").IsUnprotected() {
		t.Error("expected IsUnprotected()=true on blank screen")
	}
	if term.IsUnprotected() {
		t.Error("expected IsUnprotected()=false when protected fields exist")
	}

	// NextUnprotectedField finds position 6
	if next := term.NextUnprotectedField(0); next != 6 {
		t.Errorf("NextUnprotectedField(0) = %d, want 6", next)
	}

	// KeyDataValidated starting on protected field auto-skips to numeric field (pos 6)
	// and filters out non-numeric characters while keeping digits
	term.CurAdd = 1
	if err := term.KeyDataValidated("A1B2.3"); err != nil {
		t.Errorf("KeyDataValidated error: %v", err)
	}
	if term.CurAdd != 10 {
		t.Errorf("CurAdd after numeric input = %d, want 10", term.CurAdd)
	}

	// NextData finds non-zero data range
	start, end := term.NextData(0, 20)
	if start != 1 || end <= start {
		t.Errorf("NextData(0, 20) = (%d, %d), want start=1 end>1", start, end)
	}

	// SelectorPen on non-detectable field is a no-op; on '?' selection field toggles '?' -> '>' without AID;
	// on ' ' attention field sends AID 0x7E
	if err := term.SelectorPen(1); err != nil {
		t.Errorf("SelectorPen(non-detectable) error: %v", err)
	}
	if len(sent) != 0 {
		t.Errorf("expected no AID for non-detectable field, got %d", len(sent))
	}
	if err := term.SelectorPen(13); err != nil {
		t.Errorf("SelectorPen(selection '?') error: %v", err)
	}
	if len(sent) != 0 {
		t.Errorf("expected no AID for '?' selection field, got %x", sent)
	}
	if got := CP037.DecodeByte(term.PlaneDC[13]); got != '>' {
		t.Errorf("expected designator '>' after toggle, got %q", got)
	}

	// All 3270 colors & highlights
	for _, c := range []byte{0x00, 0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF, 0x10} {
		_, _ = Color3270ToANSI(c)
	}
	for _, eh := range []byte{0x00, 0xF0, 0xF1, 0xF2, 0xF4, 0xF8, 0x99} {
		_ = HighlightName(eh)
	}

	// Encoding helpers: DecodeByte, EncodeRune, RegisterCodePage
	if r := CP037.DecodeByte(0xC1); r != 'A' {
		t.Errorf("CP037.DecodeByte(0xC1) = %q, want 'A'", r)
	}
	if b, ok := CP037.EncodeRune('A'); !ok || b != 0xC1 {
		t.Errorf("CP037.EncodeRune('A') = (0x%02x, %v), want (0xC1, true)", b, ok)
	}
	customCP := &CodePage{Name: "custom037", Number: 37, Charmap: CP037.Charmap}
	RegisterCodePage(customCP)
	if cp, err := GetCodePage("custom037"); err != nil || cp != customCP {
		t.Errorf("GetCodePage(custom037) = (%v, %v)", cp, err)
	}
}

func TestStartTLSOverPipeAndClose(t *testing.T) {
	// Generate an ephemeral self-signed TLS certificate in memory
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey error: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate error: %v", err)
	}
	serverCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}

	client, server := net.Pipe()
	serverErr := make(chan error, 1)
	go func() {
		tlsSrv := tls.Server(server, serverCfg)
		err := tlsSrv.Handshake()
		if err == nil {
			// Drain until client closes so closeNotify completes without blocking
			buf := make([]byte, 64)
			for {
				if _, rerr := tlsSrv.Read(buf); rerr != nil {
					break
				}
			}
		}
		_ = tlsSrv.Close()
		serverErr <- err
	}()

	term := NewTerminal("tls")
	term.Conn = client
	term.startTLSHostname = "localhost"
	term.MaxTLSVersion = tls.VersionTLS12

	if err := term.StartTLS(false); err != nil {
		t.Fatalf("StartTLS error: %v", err)
	}
	if tlsConn, ok := term.Conn.(*tls.Conn); !ok || tlsConn.ConnectionState().Version != tls.VersionTLS12 {
		t.Errorf("expected negotiated TLS 1.2 when MaxTLSVersion=TLS12")
	}
	if !term.IsSecure() || !term.IsStartTLSCompleted() || term.IsCertVerified() || term.IsHostVerified() {
		t.Errorf("unexpected TLS state: secure=%v starttls=%v cert=%v host=%v",
			term.IsSecure(), term.IsStartTLSCompleted(), term.IsCertVerified(), term.IsHostVerified())
	}
	if err := term.StartTLS(false); err == nil {
		t.Error("second StartTLS should fail")
	}
	_ = term.GetSocketType()
	if err := term.Close(); err != nil {
		t.Errorf("Close error: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Errorf("server TLS handshake error: %v", err)
	}
}

func TestUpstreamV070NegotiationUpdates(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()

	term := NewTerminal("v070")
	term.Conn = client
	term.LUName = "MYLU01"

	received := make(chan []byte, 16)
	go func() {
		buf := make([]byte, 1024)
		for {
			n, err := server.Read(buf)
			if n > 0 {
				cp := make([]byte, n)
				copy(cp, buf[:n])
				received <- cp
			}
			if err != nil {
				close(received)
				return
			}
		}
	}()

	// 1. PR #318: TERMINAL-TYPE IS includes @LUName when LUName is set
	term.ProcessNegotiation([]byte{IAC, SB, OptTerminalType, 0x01, IAC, SE})
	if got := <-received; !bytes.Contains(got, []byte("IBM-DYNAMIC@MYLU01")) {
		t.Errorf("TERMINAL-TYPE IS = %q, want IBM-DYNAMIC@MYLU01", got)
	}

	// 2. PR #335: Host sends FUNCTIONS REQUEST with unsupported + supported -> counter-offer REQUEST [RESPONSES]
	term.ProcessNegotiation([]byte{IAC, SB, OptTN3270E, TN3270E_FUNCTIONS, TN3270E_REQUEST, 0x00, 0x02, IAC, SE})
	wantCounter := []byte{IAC, SB, OptTN3270E, TN3270E_FUNCTIONS, TN3270E_REQUEST, 0x02, IAC, SE}
	if got := <-received; !bytes.Equal(got, wantCounter) {
		t.Errorf("FUNCTIONS REQUEST counter-offer = %x, want %x", got, wantCounter)
	}

	// 3. PR #335: Host sends FUNCTIONS REQUEST with only supported [RESPONSES] -> reply FUNCTIONS IS [RESPONSES]
	term.ProcessNegotiation([]byte{IAC, SB, OptTN3270E, TN3270E_FUNCTIONS, TN3270E_REQUEST, 0x02, IAC, SE})
	wantIS := []byte{IAC, SB, OptTN3270E, TN3270E_FUNCTIONS, TN3270E_IS, 0x02, IAC, SE}
	if got := <-received; !bytes.Equal(got, wantIS) {
		t.Errorf("FUNCTIONS REQUEST accept = %x, want %x", got, wantIS)
	}
	if !term.TN3270EResponses {
		t.Error("expected TN3270EResponses=true after accepting RESPONSES")
	}

	// 4. PR #335: Host sends DEVICE-TYPE REJECT REASON DEVICE-IN-USE (1) -> closes session
	term.ProcessNegotiation([]byte{IAC, SB, OptTN3270E, TN3270E_DEVICE_TYPE, 0x06, 0x05, 0x01, IAC, SE})
	if !term.SesLost {
		t.Error("expected SesLost=true after DEVICE-TYPE REJECT")
	}
}
