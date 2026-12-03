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
	"os"
	"strings"
	"time"
)

// GetFile initiates an IND$FILE GET transfer from the host to a local file.
// Ported from Python get_file().
func (t *Terminal) GetFile(parms, filename string, assist bool) error {
	t.logger().Info("starting GetFile", "filename", filename, "parms", parms, "assist", assist)

	opts := strings.ToUpper(parms)
	mode := "wb"

	if assist {
		if strings.Contains(opts, "ASCII") && strings.Contains(opts, "CRLF") {
			mode = "w" // text mode
		}
	}

	if strings.Contains(opts, " APPEND ") {
		if mode == "w" {
			mode = "a"
		} else {
			mode = "ab"
		}
	}

	// Open the local file for writing
	flag := os.O_CREATE | os.O_WRONLY
	if mode == "a" || mode == "ab" {
		flag |= os.O_APPEND
	} else {
		flag |= os.O_TRUNC
	}

	file, err := os.OpenFile(filename, flag, 0600) // #nosec G304 -- filename is explicitly provided by the caller
	if err != nil {
		return fmt.Errorf("failed to open file %s: %w", filename, err)
	}

	// Set DDMFile so DDM Data handler can write to it
	t.mu.Lock()
	t.DDMFile = file
	t.DDMMsg = ""
	t.mu.Unlock()

	// Enter the IND$FILE command
	cmd := "IND$FILE GET " + parms
	t.logger().Debug("entering IND$FILE command", "cmd", cmd)
	if err := t.Enter(cmd); err != nil {
		t.mu.Lock()
		f := t.DDMFile
		t.DDMFile = nil
		t.mu.Unlock()
		if f != nil {
			_ = f.Close()
		}
		return fmt.Errorf("failed to send IND$FILE command: %w", err)
	}

	// Wait for DDMMsg to be set by processDDMData (on MSG receipt)
	timeout := time.After(60 * time.Second)
	for {
		t.mu.Lock()
		msg := t.DDMMsg
		lost := t.SesLost
		t.mu.Unlock()
		if msg != "" || lost {
			break
		}
		select {
		case <-timeout:
			t.mu.Lock()
			f := t.DDMFile
			t.DDMFile = nil
			t.mu.Unlock()
			if f != nil {
				_ = f.Close()
			}
			return fmt.Errorf("timeout waiting for file transfer complete")
		default:
			t.Wait(3 * time.Second)
		}
	}

	// Close the file if processDDMClose has not already closed it
	t.mu.Lock()
	f := t.DDMFile
	t.DDMFile = nil
	msg := t.DDMMsg
	lost := t.SesLost
	t.mu.Unlock()
	if f != nil {
		if err := f.Close(); err != nil {
			return fmt.Errorf("failed to close file %s: %w", filename, err)
		}
	}

	if lost {
		return fmt.Errorf("session lost during file transfer")
	}

	// Check for transfer completion message
	if !strings.HasPrefix(msg, "TRANS03") && msg != "" {
		return fmt.Errorf("transfer error: %s", msg)
	}

	t.logger().Info("GetFile complete", "msg", msg)
	return nil
}

// PutFile initiates an IND$FILE PUT transfer to the host from a local file.
// Ported from Python put_file().
func (t *Terminal) PutFile(filename, parms string, assist bool) error {
	t.logger().Info("starting PutFile", "filename", filename, "parms", parms, "assist", assist)

	// Open the local file for reading
	file, err := os.Open(filename) // #nosec G304 -- filename is explicitly provided by the caller
	if err != nil {
		return fmt.Errorf("failed to open file %s: %w", filename, err)
	}

	// Set DDMFile so DDM Get handler can read from it
	t.mu.Lock()
	t.DDMFile = file
	t.DDMMsg = ""
	t.mu.Unlock()

	// Enter the IND$FILE command
	cmd := "IND$FILE PUT " + parms
	t.logger().Debug("entering IND$FILE command", "cmd", cmd)
	if err := t.Enter(cmd); err != nil {
		t.mu.Lock()
		f := t.DDMFile
		t.DDMFile = nil
		t.mu.Unlock()
		if f != nil {
			_ = f.Close()
		}
		return fmt.Errorf("failed to send IND$FILE command: %w", err)
	}

	// Wait for DDMMsg to be set (on MSG receipt after all data sent)
	timeout := time.After(60 * time.Second)
	for {
		t.mu.Lock()
		msg := t.DDMMsg
		lost := t.SesLost
		t.mu.Unlock()
		if msg != "" || lost {
			break
		}
		select {
		case <-timeout:
			t.mu.Lock()
			f := t.DDMFile
			t.DDMFile = nil
			t.mu.Unlock()
			if f != nil {
				_ = f.Close()
			}
			return fmt.Errorf("timeout waiting for file transfer complete")
		default:
			t.Wait(3 * time.Second)
		}
	}

	// Close the file if processDDMClose has not already closed it
	t.mu.Lock()
	f := t.DDMFile
	t.DDMFile = nil
	msg := t.DDMMsg
	lost := t.SesLost
	t.mu.Unlock()
	if f != nil {
		if err := f.Close(); err != nil {
			return fmt.Errorf("failed to close file %s: %w", filename, err)
		}
	}

	if lost {
		return fmt.Errorf("session lost during file transfer")
	}

	if !strings.HasPrefix(msg, "TRANS03") && msg != "" {
		return fmt.Errorf("transfer error: %s", msg)
	}

	t.logger().Info("PutFile complete", "msg", msg)
	return nil
}
