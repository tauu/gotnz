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
	"testing"
)

func TestTabNavigation(t *testing.T) {
	term := NewTerminal("TestTerm")
	term.MaxRow = 24
	term.MaxCol = 80
	term.BufferSize = term.MaxRow * term.MaxCol

	// Define two unprotected fields
	// Field 1 at (10, 10) -> index 810
	// Field 2 at (15, 10) -> index 1210
	
	idx1 := 10*80 + 10
	idx2 := 15*80 + 10
	
	term.PlaneFA[idx1] = 0x00 // Unprotected (0x00 masked with Bit6 in real code usually, but let's say 0x00 is unprotected if no bits set)
	// Actually, field attributes in 3270 have specific bits. 
	// Bit 2 (0x20) is Protected. So 0x00 is unprotected.
	// But the code checks t.PlaneFA[pos] != 0 to identify it as a field attribute.
	term.PlaneFA[idx1] = 0x01 // Unprotected, modified (just to make it non-zero)
	term.PlaneFA[idx2] = 0x01 // Unprotected, modified

	term.CurAdd = idx1 + 1 // Inside first field

	// Pressing Tab should move to second field (idx2 + 1)
	term.KeyTab()

	if term.CurAdd != idx2+1 {
		t.Errorf("Expected cursor at %d after Tab, got %d", idx2+1, term.CurAdd)
	}

	// Pressing Tab again should wrap to first field
	term.KeyTab()
	if term.CurAdd != idx1+1 {
		t.Errorf("Expected cursor at %d after second Tab, got %d", idx1+1, term.CurAdd)
	}
}

func TestBacktabNavigation(t *testing.T) {
	term := NewTerminal("TestTerm")
	term.MaxRow = 24
	term.MaxCol = 80
	term.BufferSize = term.MaxRow * term.MaxCol

	idx1 := 10*80 + 10
	idx2 := 15*80 + 10
	
	term.PlaneFA[idx1] = 0x01 // Unprotected
	term.PlaneFA[idx2] = 0x01 // Unprotected

	term.CurAdd = idx2 + 1 // Inside second field

	// Pressing Backtab should move to first field (idx1 + 1)
	term.KeyBacktab()

	if term.CurAdd != idx1+1 {
		t.Errorf("Expected cursor at %d after Backtab, got %d", idx1+1, term.CurAdd)
	}

	// Pressing Backtab again should wrap to second field
	term.KeyBacktab()
	if term.CurAdd != idx2+1 {
		t.Errorf("Expected cursor at %d after second Backtab, got %d", idx2+1, term.CurAdd)
	}
}
