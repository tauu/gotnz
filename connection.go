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
	"crypto/tls"
	"fmt"
	"net"
)

// Connect connects the Terminal to the specified host and port.
// If secure is true, uses TLS. verifyCert controls certificate validation.
func (t *Terminal) Connect(host string, port int, secure bool, verifyCert bool) error {
	t.mu.Lock()
	if t.Conn != nil {
		t.mu.Unlock()
		return fmt.Errorf("already connected")
	}
	t.mu.Unlock()

	address := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	var conn net.Conn
	var err error

	if secure {
		config := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			MaxVersion:         t.MaxTLSVersion,
			ServerName:         host,
			InsecureSkipVerify: !verifyCert, // #nosec G402 -- caller-controlled via verifyCert parameter
		}
		tlsConn, tlsErr := tls.Dial("tcp", address, config)
		if tlsErr != nil {
			return fmt.Errorf("failed to connect: %w", tlsErr)
		}
		conn = tlsConn
		t.Secure_ = true
		t.CertVerified_ = verifyCert
		t.HostVerified_ = verifyCert
	} else {
		conn, err = net.Dial("tcp", address)
		if err != nil {
			return fmt.Errorf("failed to connect: %w", err)
		}
		// Store hostname in case StartTLS is needed later
		t.startTLSHostname = host
	}

	t.mu.Lock()
	t.Conn = conn
	t.SesLost = false
	t.mu.Unlock()

	go t.readLoop()

	if t.OnConnectStateChange != nil {
		t.OnConnectStateChange()
	}

	return nil
}

// readLoop is the main connection read loop.
// Sets SesLost on disconnect and notifies wait primitives.
func (t *Terminal) readLoop() {
	buf := make([]byte, 8192)
	for {
		t.mu.Lock()
		conn := t.Conn
		t.mu.Unlock()
		if conn == nil {
			return
		}

		n, err := conn.Read(buf)
		if n > 0 {
			t.BytesReceived += n
			t.processIncoming(buf[:n])
		}
		if err != nil {
			t.logger().Error("connection read error", "err", err)
			t.mu.Lock()
			t.SesLost = true
			t.mu.Unlock()
			t.NotifyUpdate() // Wake any blocking Wait* primitives
			if t.OnConnectStateChange != nil {
				t.OnConnectStateChange()
			}
			return
		}
	}
}

func (t *Terminal) processIncoming(data []byte) {
	i := 0
	for i < len(data) {
		b := data[i]

		if b == IAC {
			rem := data[i:]
			if len(rem) < 2 {
				// Fragment, save for next read
				return
			}
			cmd := rem[1]

			switch {
			case cmd == IAC:
				// IAC IAC = escaped 0xFF data byte
				t.recordBuf = append(t.recordBuf, 0xFF)
				i += 2

			case cmd == EOR:
				// End of record — dispatch accumulated 3270 data
				if len(t.recordBuf) > 0 {
					if err := t.Process3270DS(t.recordBuf); err != nil {
						t.logger().Error("3270 data stream error", "err", err)
					}
					t.recordBuf = t.recordBuf[:0]
				}
				i += 2

			case cmd == SB:
				// Subnegotiation: find IAC SE
				foundSE := false
				for k := i + 2; k < len(data)-1; k++ {
					if data[k] == IAC && data[k+1] == SE {
						t.ProcessNegotiation(data[i : k+2])
						i = k + 2
						foundSE = true
						break
					}
				}
				if !foundSE {
					return // Fragmented SB
				}

			case cmd >= 251 && cmd <= 254: // WILL, WONT, DO, DONT
				if i+2 < len(data) {
					t.ProcessNegotiation(data[i : i+3])
					i += 3
				} else {
					return // Fragment
				}

			default:
				// Other 2-byte IAC commands
				t.ProcessNegotiation(data[i : i+2])
				i += 2
			}
		} else {
			// Regular data byte — accumulate into record buffer
			t.recordBuf = append(t.recordBuf, b)
			i++
		}
	}
}

// ── Shutdown ─────────────────────────────────────────────────────────

// Shutdown performs a graceful shutdown of the connection.
// Marks the session as lost and closes the underlying connection.
func (t *Terminal) Shutdown() {
	t.mu.Lock()
	t.SesLost = true
	conn := t.Conn
	t.Conn = nil
	t.mu.Unlock()

	if conn != nil {
		if err := conn.Close(); err != nil {
			t.logger().Debug("connection close error", "err", err)
		}
	}
	t.NotifyUpdate()

	if t.OnConnectStateChange != nil {
		t.OnConnectStateChange()
	}
}

// Close closes the Terminal connection (same as before, but also sets SesLost).
func (t *Terminal) Close() error {
	t.mu.Lock()
	t.SesLost = true
	conn := t.Conn
	t.Conn = nil
	t.mu.Unlock()

	var err error
	if conn != nil {
		err = conn.Close()
	}

	if t.OnConnectStateChange != nil {
		t.OnConnectStateChange()
	}

	return err
}

// ── StartTLS ─────────────────────────────────────────────────────────

// StartTLS upgrades the existing plain connection to TLS.
// Uses the hostname from the original Connect call for server name verification.
// verifyCert controls whether the server certificate is validated.
func (t *Terminal) StartTLS(verifyCert bool) error {
	t.mu.Lock()
	conn := t.Conn
	hostname := t.startTLSHostname
	t.mu.Unlock()

	if conn == nil {
		return fmt.Errorf("not connected")
	}

	if t.Secure_ {
		return fmt.Errorf("already using TLS")
	}

	config := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         t.MaxTLSVersion,
		ServerName:         hostname,
		InsecureSkipVerify: !verifyCert, // #nosec G402 -- caller-controlled via verifyCert parameter
	}

	// Wrap the existing connection in TLS
	tlsConn := tls.Client(conn, config)
	if err := tlsConn.Handshake(); err != nil {
		t.logger().Error("StartTLS handshake failed", "err", err)
		t.mu.Lock()
		t.SesLost = true
		t.mu.Unlock()
		t.NotifyUpdate()
		return fmt.Errorf("StartTLS handshake failed: %w", err)
	}

	t.mu.Lock()
	t.Conn = tlsConn
	t.Secure_ = true
	t.StartTLSCompleted_ = true
	t.CertVerified_ = verifyCert
	t.HostVerified_ = verifyCert && hostname != ""
	t.mu.Unlock()

	t.logger().Info("StartTLS upgrade completed")

	if t.OnConnectStateChange != nil {
		t.OnConnectStateChange()
	}

	return nil
}

// ── Connection Info ──────────────────────────────────────────────────

// GetPeerName returns the remote address of the connection, or empty if not connected.
func (t *Terminal) GetPeerName() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.Conn == nil {
		return ""
	}
	return t.Conn.RemoteAddr().String()
}

// GetSocketType returns the network type of the connection (e.g. "tcp"), or empty.
func (t *Terminal) GetSocketType() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.Conn == nil {
		return ""
	}
	return t.Conn.RemoteAddr().Network()
}

// ── TLS State Queries ────────────────────────────────────────────────

// IsSecure returns true if the connection is encrypted (TLS).
func (t *Terminal) IsSecure() bool {
	return t.Secure_
}

// IsCertVerified returns true if the server certificate was verified as trusted.
func (t *Terminal) IsCertVerified() bool {
	return t.CertVerified_
}

// IsHostVerified returns true if the server hostname was verified.
func (t *Terminal) IsHostVerified() bool {
	return t.HostVerified_
}

// IsStartTLSCompleted returns true if a StartTLS upgrade was successfully completed.
func (t *Terminal) IsStartTLSCompleted() bool {
	return t.StartTLSCompleted_
}

// IsTN3270 returns true if the connection is in 3270 mode (not NVT).
func (t *Terminal) IsTN3270() bool {
	return t.EORMode
}

// IsTN3270E returns true if TN3270E negotiation completed.
func (t *Terminal) IsTN3270E() bool {
	return t.TN3270EActive
}
