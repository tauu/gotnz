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

package main

import (
	"log/slog"
	"os"
	"time"

	tnz "github.com/tauu/gotnz"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	logger.Info("starting TN3270 logon example")

	term := tnz.NewTerminal("MyTerm")
	term.Logger = logger

	// Example connection
	if err := term.Connect("127.0.0.1", 2023, false, false); err != nil {
		logger.Error("failed to connect", "err", err)
		os.Exit(1)
	}
	defer term.Close()

	logger.Info("connected successfully")

	// Wait a bit for initial negotiations and screen data
	time.Sleep(2 * time.Second)

	logger.Info("initial screen dump", "screen", term.ScreenString(true))

	// Simulate entering credentials
	term.SetCursorPosition(2, 10) // move to user field
	term.KeyData("MYUSER")
	term.SetCursorPosition(3, 10) // move to password field
	term.KeyData("MYPASS")

	// Press Enter
	if err := term.Enter(""); err != nil {
		logger.Error("failed to send logon credentials", "err", err)
		os.Exit(1)
	}
	logger.Info("sent logon credentials")

	// Keep link alive temporarily to observe
	time.Sleep(2 * time.Second)

	logger.Info("logon example finished")
}
