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
	"log/slog"
	"net"
	"os"
	"sync"
)

var discardLogger = slog.New(slog.DiscardHandler)

// Terminal represents a TN3270 terminal session.
type Terminal struct {
	Name              string
	UseTN3270E        bool
	LUName            string
	Colors            int
	CapableColor      bool // True if terminal claims color support
	ExtendedColorMode bool // True when extended colors are active on screen

	Conn net.Conn
	mu   sync.Mutex

	BytesSent     int
	BytesReceived int

	TerminalType string
	MaxRow       int
	MaxCol       int
	AltMaxRow    int
	AltMaxCol    int
	BufferSize   int

	CurAdd    int
	BufAdd    int
	Addr16Bit bool
	AID       byte // Current AID (Attention Identifier)

	// Data buffers
	PlaneDC []byte // data characters
	PlaneFA []byte // field attributes
	PlaneEH []byte // extended hilite
	PlaneCS []byte // character set
	PlaneFG []byte // foreground color
	PlaneBG []byte // background color

	// WSF/DDM state
	ReadState   ReadState
	ReplyMode   int
	ReplyCAttrs []byte
	DDMOpen     bool
	DDMUpload   bool
	DDMFile     *os.File
	DDMLastData []byte
	DDMRecNum   uint32 // Record counter for DDM acks
	DDMData     bool   // True when transfer is FT:DATA (file content)
	DDMAscii    bool   // True when transfer uses ASCII (not EBCDIC)
	DDMMsg      string // Completion/error message from host
	DDMPendISF  []byte // Pre-read structured field for upload
	DDMPendBuf  []byte // Buffered pending upload data for encoding
	DDMLimIn    int    // Max inbound structured field size

	// Encoding
	Encoding_ *CodePage // Active code page (default: CP037)

	// TN3270E state
	TN3270EActive    bool   // True when TN3270E negotiation completed
	TN3270EResponses bool   // True when RESPONSES function is negotiated
	SeqNumber        uint16 // Current TN3270E sequence number

	// Keyboard and automation state
	KeyboardLocked bool       // True when keyboard input is rejected
	SystemLockWait bool       // True when host has locked input
	PWait          bool       // True during host processing wait
	updateCond     *sync.Cond // Condition for wait primitives

	// Telnet option tracking (prevents duplicate responses)
	LocalDo    []byte // Options we have sent DO for
	LocalWill  []byte // Options we have sent WILL for
	LocalWont  []byte // Options we have sent WONT for
	LocalDont  []byte // Options we have sent DONT for
	RemoteDo   []byte // Options the remote has sent DO for
	RemoteWill []byte // Options the remote has sent WILL for
	RemoteWont []byte // Options the remote has sent WONT for
	RemoteDont []byte // Options the remote has sent DONT for

	// Telnet mode state
	BinaryLocal  bool // TRANSMIT-BINARY local→remote
	BinaryRemote bool // TRANSMIT-BINARY remote→local
	EORMode      bool // End-Of-Record mode negotiated
	TN3270Mode   bool // True when in 3270 mode (not NVT)
	SesLost      bool // True when session/connection is lost

	// TLS state
	MaxTLSVersion      uint16 // Optional maximum TLS version (e.g., tls.VersionTLS12); 0 uses Go's default
	Secure_            bool   // Connection is encrypted
	CertVerified_      bool   // Server certificate was verified
	HostVerified_      bool   // Server hostname was verified
	StartTLSCompleted_ bool   // StartTLS upgrade completed
	startTLSHostname   string // Hostname for StartTLS SNI

	recordBuf []byte // accumulates 3270 record data between IAC EOR markers

	OnRefresh            func()             // Callback for screen updates
	OnConnectStateChange func()             // Callback for connection status changes
	OnErase              func()             // Callback for screen erase
	OnSendRaw            func([]byte) error // Optional raw 3270 send hook (bypasses Telnet IAC/EOR framing)

	// Logger is an optional structured logger for protocol and terminal events.
	// If nil, log output is discarded.
	Logger *slog.Logger
}

func (t *Terminal) logger() *slog.Logger {
	if t.Logger != nil {
		return t.Logger
	}
	return discardLogger
}

// NewTerminal creates a new TN3270 Terminal instance.
func NewTerminal(name string) *Terminal {
	if name == "" {
		name = "TN3270"
	}

	t := &Terminal{
		Name:         name,
		CapableColor: true,
		TerminalType: "IBM-DYNAMIC",
		MaxRow:       24,
		MaxCol:       80,
		AltMaxRow:    24,
		AltMaxCol:    80,
		DDMLimIn:     4096,
	}

	t.BufferSize = t.MaxRow * t.MaxCol
	t.PlaneDC = make([]byte, t.BufferSize)
	t.PlaneFA = make([]byte, t.BufferSize)
	t.PlaneEH = make([]byte, t.BufferSize)
	t.PlaneCS = make([]byte, t.BufferSize)
	t.PlaneFG = make([]byte, t.BufferSize)
	t.PlaneBG = make([]byte, t.BufferSize)
	t.updateCond = sync.NewCond(&t.mu)

	return t
}
