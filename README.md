# gotnz

[![CI](https://github.com/tauu/gotnz/actions/workflows/ci.yml/badge.svg)](https://github.com/tauu/gotnz/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/tauu/gotnz.svg)](https://pkg.go.dev/github.com/tauu/gotnz)
[![codecov](https://codecov.io/gh/tauu/gotnz/graph/badge.svg)](https://codecov.io/gh/tauu/gotnz)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

`gotnz` is a Go port of IBM's [`tnz`](https://github.com/IBM/tnz) TN3270 / TN3270E terminal emulator library.

> **Disclaimer:** This is an independent, unofficial Go port of IBM `tnz` and is not affiliated with or endorsed by IBM. The port from Python to Go was performed with the assistance of an AI tool.

## Features

- TN3270 and TN3270E protocol negotiation (including Telnet option tracking, TLS, and StartTLS)
- 3270 data stream parsing and screen buffer management (field attributes, extended color, highlighting, character sets)
- Keyboard actions, cursor movement, field navigation (Tab / Backtab), and AID keys (Enter, Clear, PA1–PA3, PF1–PF24)
- Write Structured Field (WSF), Query Reply, and `IND$FILE` / DDM file transfer (`GetFile` / `PutFile`)
- EBCDIC code page support (`cp037`, `cp1047`, `cp1140`) via `golang.org/x/text`
- Structured logging via Go's standard `log/slog` (`Terminal.Logger`, silent by default)

## Installation

```bash
go get github.com/tauu/gotnz
```

Requires Go 1.24 or later.

## Usage

```go
package main

import (
	"log/slog"
	"os"
	"time"

	tnz "github.com/tauu/gotnz"
)

func main() {
	term := tnz.NewTerminal("MyTerm")
	term.Logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	if err := term.Connect("127.0.0.1", 2023, false, false); err != nil {
		panic(err)
	}
	defer term.Close()

	time.Sleep(2 * time.Second)
	println(term.ScreenString(true))

	term.SetCursorPosition(2, 10)
	term.KeyData("MYUSER")
	term.Enter("")
}
```

See [examples/logon/main.go](examples/logon/main.go) for a complete runnable example.

## Logging

By default, `Terminal.Logger` is `nil` and all library log output is discarded. To enable structured logging, assign a `*slog.Logger` to `term.Logger` (use `slog.LevelDebug` for full Telnet/3270 protocol traces).

## Testing & Parity Vectors

Run the pure-Go test suite (including golden parity tests derived from IBM's Python `tnz`):

```bash
go test -race -v ./...
```

To regenerate [testdata/golden_vectors.json](testdata/golden_vectors.json) after upstream changes to IBM's Python `tnz`:

```bash
# With `tnz` installed in your Python environment (`pip install tnz`):
go generate ./...

# Or against a local checkout of https://github.com/IBM/tnz:
python3 scripts/gen_golden_vectors.py --tnz-path /path/to/tnz
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attribution to IBM `tnz`.
