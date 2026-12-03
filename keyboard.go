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
	"context"
	"errors"
	"strings"
	"sync"
	"time"
)

// ErrKeyboardLocked is returned when input is rejected due to keyboard lock.
var ErrKeyboardLocked = errors.New("keyboard is locked")

// ErrTimeout is returned when a wait operation times out.
var ErrTimeout = errors.New("wait timed out")

// Keyboard/automation state fields for the Terminal struct are defined
// in tnz.go. They include:
//   KeyboardLocked  bool
//   SystemLockWait  bool
//   PWait           bool
//   updateCond      *sync.Cond

// InitWait initializes the condition variable used by wait primitives.
// Must be called before using any Wait* methods.
func (t *Terminal) InitWait() {
	if t.updateCond == nil {
		t.updateCond = sync.NewCond(&t.mu)
	}
}

// NotifyUpdate signals any goroutines waiting on screen updates.
// Called internally when the screen buffer changes (e.g. from processWrite).
func (t *Terminal) NotifyUpdate() {
	if t.updateCond != nil {
		t.updateCond.Broadcast()
	}
}

// restoreKeyboardLocked updates keyboard state fields; caller must hold t.mu.
func (t *Terminal) restoreKeyboardLocked() {
	t.AID = 0x60 // AID_NONE
	t.ReadState = ReadStateNormal
	t.SystemLockWait = false
	t.PWait = false
	t.KeyboardLocked = false
}

// RestoreKeyboard performs a host-initiated keyboard restore.
// Ported from Python's _restore_keyboard.
func (t *Terminal) RestoreKeyboard() {
	t.mu.Lock()
	t.restoreKeyboardLocked()
	t.mu.Unlock()
	t.logger().Debug("keyboard restored")
	t.NotifyUpdate()
}

// IsKeyboardLocked returns true if the keyboard is currently locked.
func (t *Terminal) IsKeyboardLocked() bool {
	return t.KeyboardLocked || t.SystemLockWait || t.PWait
}

// WaitUnlock blocks until the keyboard is unlocked or timeout expires.
// Returns nil if unlocked, ErrTimeout on timeout.
func (t *Terminal) WaitUnlock(timeout time.Duration) error {
	t.InitWait()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	done := make(chan struct{})
	go func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		for t.IsKeyboardLocked() {
			select {
			case <-ctx.Done():
				t.updateCond.Broadcast()
				return
			default:
			}
			t.updateCond.Wait()
		}
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		t.updateCond.Broadcast() // wake the goroutine
		return ErrTimeout
	}
}

// WaitForString blocks until the specified string appears on the screen,
// or timeout expires. Returns nil if found, ErrTimeout on timeout.
func (t *Terminal) WaitForString(s string, timeout time.Duration) error {
	t.InitWait()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	done := make(chan struct{})
	go func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		for {
			screen := t.ScreenString(false)
			if strings.Contains(screen, s) {
				close(done)
				return
			}
			select {
			case <-ctx.Done():
				t.updateCond.Broadcast()
				return
			default:
			}
			t.updateCond.Wait()
		}
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		t.updateCond.Broadcast()
		return ErrTimeout
	}
}

// WaitCursor blocks until the cursor is at the specified position,
// or timeout expires. Returns nil if cursor at position, ErrTimeout on timeout.
func (t *Terminal) WaitCursor(row, col int, timeout time.Duration) error {
	t.InitWait()
	targetAddr := row*t.MaxCol + col
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	done := make(chan struct{})
	go func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		for t.CurAdd != targetAddr {
			select {
			case <-ctx.Done():
				t.updateCond.Broadcast()
				return
			default:
			}
			t.updateCond.Wait()
		}
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		t.updateCond.Broadcast()
		return ErrTimeout
	}
}

// Wait blocks until any screen update occurs or timeout expires.
// Returns true if an update was received, false on timeout.
func (t *Terminal) Wait(timeout time.Duration) bool {
	t.InitWait()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	done := make(chan struct{})
	go func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.updateCond.Wait()
		close(done)
	}()

	select {
	case <-done:
		return true
	case <-ctx.Done():
		t.updateCond.Broadcast()
		return false
	}
}
