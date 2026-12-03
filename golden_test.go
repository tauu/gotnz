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

//go:generate python3 scripts/gen_golden_vectors.py

package tnz

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type goldenVectors struct {
	PythonTnzVersion any `json:"python_tnz_version"`
	Bit6             []struct {
		Input  int  `json:"input"`
		Output byte `json:"output"`
	} `json:"bit6"`
	Addressing []struct {
		Rows   int  `json:"rows"`
		Cols   int  `json:"cols"`
		Addr16 bool `json:"addr16"`
		Cases  []struct {
			Addr     int    `json:"addr"`
			BytesHex string `json:"bytes_hex"`
			Decoded  int    `json:"decoded"`
		} `json:"cases"`
	} `json:"addressing"`
	DataStream []struct {
		Name        string   `json:"name"`
		PayloadsHex []string `json:"payloads_hex"`
		SliceStart  int      `json:"slice_start"`
		SliceEnd    int      `json:"slice_end"`
		CurAdd      int      `json:"curadd"`
		ScrStr      string   `json:"scrstr"`
		PlaneDCHex  string   `json:"plane_dc_hex"`
		PlaneFAHex  string   `json:"plane_fa_hex"`
		PlaneFGHex  string   `json:"plane_fg_hex"`
		PlaneEHHex  string   `json:"plane_eh_hex"`
	} `json:"datastream"`
	Editing []struct {
		Name            string   `json:"name"`
		SetupPayloadHex string   `json:"setup_payload_hex"`
		Ops             [][]any  `json:"ops"`
		CurAdd          int      `json:"curadd"`
		ScrStr          string   `json:"scrstr"`
		SentHex         []string `json:"sent_hex"`
	} `json:"editing"`
	WSF []struct {
		Name           string   `json:"name"`
		SetupHex       []string `json:"setup_hex"`
		PayloadHex     string   `json:"payload_hex"`
		SliceStart     int      `json:"slice_start"`
		SliceEnd       int      `json:"slice_end"`
		CurAdd         int      `json:"curadd"`
		ReplyCAttrsHex string   `json:"reply_cattrs_hex"`
		PlaneDCHex     string   `json:"plane_dc_hex"`
		SentHex        []string `json:"sent_hex"`
	} `json:"wsf"`
	DDM []struct {
		Name        string   `json:"name"`
		PayloadsHex []string `json:"payloads_hex"`
		SentHex     []string `json:"sent_hex"`
	} `json:"ddm"`
}

func loadGoldenVectors(t *testing.T) goldenVectors {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "golden_vectors.json"))
	if err != nil {
		t.Fatalf("failed to read golden vectors: %v", err)
	}
	var gv goldenVectors
	if err := json.Unmarshal(data, &gv); err != nil {
		t.Fatalf("failed to parse golden vectors: %v", err)
	}
	return gv
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("invalid hex %q: %v", s, err)
	}
	return b
}

func newSizedTerminal(rows, cols int) *Terminal {
	term := NewTerminal("golden")
	term.MaxRow = rows
	term.MaxCol = cols
	term.AltMaxRow = rows
	term.AltMaxCol = cols
	term.BufferSize = rows * cols
	term.PlaneDC = make([]byte, term.BufferSize)
	term.PlaneFA = make([]byte, term.BufferSize)
	term.PlaneEH = make([]byte, term.BufferSize)
	term.PlaneCS = make([]byte, term.BufferSize)
	term.PlaneFG = make([]byte, term.BufferSize)
	term.PlaneBG = make([]byte, term.BufferSize)
	return term
}

func TestGoldenBit6(t *testing.T) {
	gv := loadGoldenVectors(t)
	for _, tc := range gv.Bit6 {
		got := Bit6(tc.Input)
		if got != tc.Output {
			t.Errorf("Bit6(%d) = 0x%02x, want 0x%02x", tc.Input, got, tc.Output)
		}
	}
}

func TestGoldenAddressing(t *testing.T) {
	gv := loadGoldenVectors(t)
	for _, group := range gv.Addressing {
		term := newSizedTerminal(group.Rows, group.Cols)
		term.Addr16Bit = group.Addr16
		for _, tc := range group.Cases {
			gotBytes := term.AddressBytes(tc.Addr)
			if hex.EncodeToString(gotBytes) != tc.BytesHex {
				t.Errorf("rows=%d cols=%d addr16=%v AddressBytes(%d) = %x, want %s",
					group.Rows, group.Cols, group.Addr16, tc.Addr, gotBytes, tc.BytesHex)
			}
			gotDecoded, err := term.Address(gotBytes)
			if err != nil {
				t.Errorf("Address(%x) error: %v", gotBytes, err)
				continue
			}
			if gotDecoded != tc.Decoded {
				t.Errorf("rows=%d cols=%d addr16=%v Address(%x) = %d, want %d",
					group.Rows, group.Cols, group.Addr16, gotBytes, gotDecoded, tc.Decoded)
			}
		}
	}
}

func TestGoldenDataStream(t *testing.T) {
	gv := loadGoldenVectors(t)
	for _, sc := range gv.DataStream {
		t.Run(sc.Name, func(t *testing.T) {
			term := newSizedTerminal(24, 80)
			for _, pHex := range sc.PayloadsHex {
				if err := term.Process3270DS(mustDecodeHex(t, pHex)); err != nil {
					t.Fatalf("Process3270DS error: %v", err)
				}
			}
			s, e := sc.SliceStart, sc.SliceEnd
			if term.CurAdd != sc.CurAdd {
				t.Errorf("CurAdd = %d, want %d", term.CurAdd, sc.CurAdd)
			}
			if got := hex.EncodeToString(term.PlaneDC[s:e]); got != sc.PlaneDCHex {
				t.Errorf("PlaneDC[%d:%d] = %s, want %s", s, e, got, sc.PlaneDCHex)
			}
			if got := hex.EncodeToString(term.PlaneFA[s:e]); got != sc.PlaneFAHex {
				t.Errorf("PlaneFA[%d:%d] = %s, want %s", s, e, got, sc.PlaneFAHex)
			}
			if got := hex.EncodeToString(term.PlaneFG[s:e]); got != sc.PlaneFGHex {
				t.Errorf("PlaneFG[%d:%d] = %s, want %s", s, e, got, sc.PlaneFGHex)
			}
			if got := hex.EncodeToString(term.PlaneEH[s:e]); got != sc.PlaneEHHex {
				t.Errorf("PlaneEH[%d:%d] = %s, want %s", s, e, got, sc.PlaneEHHex)
			}
		})
	}
}

func TestGoldenEditing(t *testing.T) {
	gv := loadGoldenVectors(t)
	for _, sc := range gv.Editing {
		t.Run(sc.Name, func(t *testing.T) {
			term := newSizedTerminal(24, 80)
			var sent []string
			term.OnSendRaw = func(b []byte) error {
				sent = append(sent, hex.EncodeToString(b))
				return nil
			}

			if err := term.Process3270DS(mustDecodeHex(t, sc.SetupPayloadHex)); err != nil {
				t.Fatalf("setup Process3270DS error: %v", err)
			}

			for _, op := range sc.Ops {
				cmd, _ := op[0].(string)
				switch cmd {
				case "key_data":
					term.KeyData(op[1].(string))
				case "key_ins_data":
					term.KeyInsData(op[1].(string))
				case "key_tab":
					term.KeyTab()
				case "key_backtab":
					term.KeyBacktab()
				case "key_curleft":
					term.KeyCursorLeft()
				case "key_curright":
					term.KeyCursorRight()
				case "key_curup":
					term.KeyCursorUp()
				case "key_curdown":
					term.KeyCursorDown()
				case "key_backspace":
					term.KeyBackspace()
				case "key_delete":
					term.KeyDelete()
				case "key_eraseeof":
					term.KeyEraseEOF()
				case "key_eraseinput":
					term.KeyEraseInput()
				case "key_home":
					term.KeyHome()
				case "key_end":
					term.KeyEnd()
				case "key_newline":
					term.KeyNewline()
				case "paste_data":
					term.PasteData(op[1].(string))
				case "set_cursor":
					term.CurAdd = int(op[1].(float64))
				case "selector_pen":
					if err := term.SelectorPen(int(op[1].(float64))); err != nil {
						t.Fatalf("SelectorPen error: %v", err)
					}
				case "enter":
					if err := term.Enter(op[1].(string)); err != nil {
						t.Fatalf("Enter error: %v", err)
					}
				default:
					t.Fatalf("unknown op %q", cmd)
				}
			}

			if term.CurAdd != sc.CurAdd {
				t.Errorf("CurAdd = %d, want %d", term.CurAdd, sc.CurAdd)
			}
			if len(sent) != len(sc.SentHex) {
				t.Fatalf("sent %d frames (%v), want %d (%v)", len(sent), sent, len(sc.SentHex), sc.SentHex)
			}
			for i := range sent {
				if sent[i] != sc.SentHex[i] {
					t.Errorf("sent[%d] = %s, want %s", i, sent[i], sc.SentHex[i])
				}
			}
		})
	}
}

func TestGoldenWSF(t *testing.T) {
	gv := loadGoldenVectors(t)
	for _, sc := range gv.WSF {
		t.Run(sc.Name, func(t *testing.T) {
			term := newSizedTerminal(24, 80)
			var sent []string
			term.OnSendRaw = func(b []byte) error {
				sent = append(sent, hex.EncodeToString(b))
				return nil
			}
			for _, pHex := range sc.SetupHex {
				if err := term.Process3270DS(mustDecodeHex(t, pHex)); err != nil {
					t.Fatalf("setup Process3270DS error: %v", err)
				}
			}
			sent = nil
			if err := term.Process3270DS(mustDecodeHex(t, sc.PayloadHex)); err != nil {
				t.Fatalf("Process3270DS error: %v", err)
			}
			s, e := sc.SliceStart, sc.SliceEnd
			if term.CurAdd != sc.CurAdd {
				t.Errorf("CurAdd = %d, want %d", term.CurAdd, sc.CurAdd)
			}
			if got := hex.EncodeToString(term.ReplyCAttrs); got != sc.ReplyCAttrsHex {
				t.Errorf("ReplyCAttrs = %s, want %s", got, sc.ReplyCAttrsHex)
			}
			if got := hex.EncodeToString(term.PlaneDC[s:e]); got != sc.PlaneDCHex {
				t.Errorf("PlaneDC[%d:%d] = %s, want %s", s, e, got, sc.PlaneDCHex)
			}
			if len(sent) != len(sc.SentHex) {
				t.Fatalf("sent %d frames (%v), want %d (%v)", len(sent), sent, len(sc.SentHex), sc.SentHex)
			}
			for i := range sent {
				if sent[i] != sc.SentHex[i] {
					t.Errorf("sent[%d] = %s, want %s", i, sent[i], sc.SentHex[i])
				}
			}
		})
	}
}

func TestGoldenDDM(t *testing.T) {
	gv := loadGoldenVectors(t)
	for _, sc := range gv.DDM {
		t.Run(sc.Name, func(t *testing.T) {
			term := newSizedTerminal(24, 80)
			var sent []string
			term.OnSendRaw = func(b []byte) error {
				sent = append(sent, hex.EncodeToString(b))
				return nil
			}
			for _, pHex := range sc.PayloadsHex {
				if err := term.Process3270DS(mustDecodeHex(t, pHex)); err != nil {
					t.Fatalf("Process3270DS error: %v", err)
				}
			}
			if len(sent) != len(sc.SentHex) {
				t.Fatalf("sent %d frames (%v), want %d (%v)", len(sent), sent, len(sc.SentHex), sc.SentHex)
			}
			for i := range sent {
				if sent[i] != sc.SentHex[i] {
					t.Errorf("sent[%d] = %s, want %s", i, sent[i], sc.SentHex[i])
				}
			}
		})
	}
}
