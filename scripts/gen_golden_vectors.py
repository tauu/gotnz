#!/usr/bin/env python3
# Copyright 2026 Georg Wechslberger
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""Generate golden parity test vectors from IBM's Python tnz implementation.

Usage:
    # Using an installed `tnz` package (e.g., `pip install tnz`):
    python3 scripts/gen_golden_vectors.py

    # Using a local checkout of https://github.com/IBM/tnz:
    python3 scripts/gen_golden_vectors.py --tnz-path /path/to/tnz
"""

import argparse
import io
import json
import os
import sys


def make_tnz(Tnz, rows=24, cols=80):
    t = Tnz("golden")
    t.maxrow = rows
    t.maxcol = cols
    t.amaxrow = rows
    t.amaxcol = cols
    t.buffer_size = rows * cols
    t.plane_dc = bytearray(t.buffer_size)
    t.plane_fa = bytearray(t.buffer_size)
    t.plane_eh = bytearray(t.buffer_size)
    t.plane_cs = bytearray(t.buffer_size)
    t.plane_fg = bytearray(t.buffer_size)
    t.plane_bg = bytearray(t.buffer_size)
    t.curadd = 0
    t.bufadd = 0
    t.pwait = False
    t.system_lock_wait = False
    sent = []
    t.send_3270_data = lambda data: sent.append(bytes(data))
    return t, sent


def wrap_wsf(sf_body):
    sf_len = (len(sf_body) + 2).to_bytes(2, "big")
    return bytes([0xF3]) + sf_len + sf_body


def generate(Tnz, bit6, tnz_version):
    vectors = {
        "python_tnz_version": tnz_version,
        "bit6": [],
        "addressing": [],
        "datastream": [],
        "editing": [],
        "wsf": [],
        "ddm": [],
    }

    # 1. Bit6 encoding for all 0..63 values
    for i in range(64):
        vectors["bit6"].append({"input": i, "output": bit6(i)})

    # 2. Buffer addressing (12-bit for 24x80, 14-bit for 62x160, 16-bit mode)
    for rows, cols, addr16, addrs in [
        (24, 80, False, [0, 1, 79, 80, 160, 1000, 1919]),
        (62, 160, False, [0, 160, 4095, 4096, 5000, 9919]),
        (24, 80, True, [0, 80, 1919]),
    ]:
        t, _ = make_tnz(Tnz, rows, cols)
        t.addr16bit = addr16
        cases = []
        for a in addrs:
            b = t.address_bytes(a)
            decoded = t.address(b)
            cases.append({
                "addr": a,
                "bytes_hex": b.hex(),
                "decoded": decoded,
            })
        vectors["addressing"].append({
            "rows": rows,
            "cols": cols,
            "addr16": addr16,
            "cases": cases,
        })

    def ebc(s):
        return s.encode("cp037")

    t0, _ = make_tnz(Tnz)
    a0 = t0.address_bytes(0)
    a6 = t0.address_bytes(6)
    a20 = t0.address_bytes(20)
    a80 = t0.address_bytes(80)
    a85 = t0.address_bytes(85)
    a90 = t0.address_bytes(90)

    # 3. 3270 Data Stream processing scenarios
    ds_scenarios = [
        {
            "name": "erase_write_fields_and_ic",
            "payloads": [
                bytes([0xF5, 0xC3])
                + bytes([0x11]) + a0 + bytes([0x1D, 0x20]) + ebc("USER:")
                + bytes([0x11]) + a6 + bytes([0x1D, 0x00, 0x13]) + ebc("HELLO")
                + bytes([0x11]) + a20 + bytes([0x1D, 0x20])
            ],
            "slice_start": 0,
            "slice_end": 25,
        },
        {
            "name": "repeat_to_address",
            "payloads": [
                bytes([0xF5, 0xC2])
                + bytes([0x11]) + a0
                + bytes([0x3C]) + t0.address_bytes(10) + ebc("-")
            ],
            "slice_start": 0,
            "slice_end": 15,
        },
        {
            "name": "sfe_extended_color_and_highlight",
            "payloads": [
                bytes([0xF5, 0xC2])
                + bytes([0x11]) + a0
                + bytes([0x29, 0x03, 0xC0, 0x20, 0x41, 0xF4, 0x42, 0xF2])
                + ebc("ALERT")
            ],
            "slice_start": 0,
            "slice_end": 10,
        },
        {
            "name": "erase_unprotected_to_address",
            "payloads": [
                bytes([0xF5, 0xC2])
                + bytes([0x11]) + a80 + bytes([0x1D, 0x00]) + ebc("12345")
                + bytes([0x11]) + a85 + bytes([0x1D, 0x20]) + ebc("KEEP")
                + bytes([0x11]) + a80 + bytes([0x12]) + a90
            ],
            "slice_start": 80,
            "slice_end": 92,
        },
        {
            "name": "set_attribute_and_write",
            "payloads": [
                bytes([0xF5, 0xC2])
                + bytes([0x11]) + a0 + bytes([0x1D, 0x20]) + ebc("NORM")
                + bytes([0x28, 0x42, 0xF6, 0x28, 0x41, 0xF2]) + ebc("YEL")
                + bytes([0x28, 0x00, 0x00]) + ebc("END")
            ],
            "slice_start": 0,
            "slice_end": 14,
        },
        {
            "name": "modify_field",
            "payloads": [
                bytes([0xF5, 0xC2])
                + bytes([0x11]) + a0 + bytes([0x1D, 0x20]) + ebc("ABC")
                + bytes([0x11]) + a0 + bytes([0x2C, 0x02, 0x42, 0xF5, 0x41, 0xF4])
            ],
            "slice_start": 0,
            "slice_end": 6,
        },
        {
            "name": "program_tab",
            "payloads": [
                bytes([0xF5, 0xC2])
                + bytes([0x11]) + a0 + bytes([0x1D, 0x20]) + ebc("LBL")
                + bytes([0x11]) + a6 + bytes([0x1D, 0x00])
                + bytes([0x11]) + a20 + bytes([0x1D, 0x20])
                + bytes([0x11]) + a0 + bytes([0x05]) + ebc("OK")
            ],
            "slice_start": 0,
            "slice_end": 12,
        },
        {
            "name": "erase_all_unprotected_cmd",
            "payloads": [
                bytes([0xF5, 0xC2])
                + bytes([0x11]) + a0 + bytes([0x1D, 0x20]) + ebc("USER:")
                + bytes([0x11]) + a6 + bytes([0x1D, 0x00]) + ebc("SECRET")
                + bytes([0x11]) + a20 + bytes([0x1D, 0x20]),
                bytes([0x6F]),  # EAU command
            ],
            "slice_start": 0,
            "slice_end": 22,
        },
    ]

    for sc in ds_scenarios:
        t, _ = make_tnz(Tnz)
        for p in sc["payloads"]:
            t._proc3270ds(p)
        s, e = sc["slice_start"], sc["slice_end"]
        vectors["datastream"].append({
            "name": sc["name"],
            "payloads_hex": [p.hex() for p in sc["payloads"]],
            "slice_start": s,
            "slice_end": e,
            "curadd": t.curadd,
            "scrstr": t.scrstr(s, e),
            "plane_dc_hex": bytes(t.plane_dc[s:e]).hex(),
            "plane_fa_hex": bytes(t.plane_fa[s:e]).hex(),
            "plane_fg_hex": bytes(t.plane_fg[s:e]).hex(),
            "plane_eh_hex": bytes(t.plane_eh[s:e]).hex(),
        })

    # 4. Editing & Read Modified (Enter) parity scenarios
    # Layout on 24x80:
    #   Row 0: (0,0) SF prot "USER:", (0,6) SF unprot (7..19), (0,20) SF prot "PASS:", (0,26) SF unprot (27..39), (0,40) SF prot
    #   Row 1: (1,0) SF prot "OPT:", (1,5) SF unprot (86..99), (1,20) SF prot
    base_screen = (
        bytes([0xF5, 0xC3])
        + bytes([0x11]) + t0.address_bytes(0) + bytes([0x1D, 0x20]) + ebc("USER:")
        + bytes([0x11]) + t0.address_bytes(6) + bytes([0x1D, 0x00, 0x13])
        + bytes([0x11]) + t0.address_bytes(20) + bytes([0x1D, 0x20]) + ebc("PASS:")
        + bytes([0x11]) + t0.address_bytes(26) + bytes([0x1D, 0x00])
        + bytes([0x11]) + t0.address_bytes(40) + bytes([0x1D, 0x20])
        + bytes([0x11]) + t0.address_bytes(80) + bytes([0x1D, 0x20]) + ebc("OPT:")
        + bytes([0x11]) + t0.address_bytes(85) + bytes([0x1D, 0x00])
        + bytes([0x11]) + t0.address_bytes(100) + bytes([0x1D, 0x20])
    )

    edit_scenarios = [
        {
            "name": "type_tab_type_enter",
            "ops": [
                ["key_data", "ALICE"],
                ["key_tab"],
                ["key_data", "SECRET"],
                ["enter", ""],
            ],
        },
        {
            "name": "type_backspace_delete_enter",
            "ops": [
                ["key_data", "ABXCD"],
                ["key_curleft"],
                ["key_curleft"],
                ["key_backspace"],
                ["key_delete"],
                ["enter", ""],
            ],
        },
        {
            "name": "type_eraseeof_enter",
            "ops": [
                ["key_data", "HELLO WORLD"],
                ["set_cursor", 12],
                ["key_eraseeof"],
                ["enter", ""],
            ],
        },
        {
            "name": "home_and_backtab",
            "ops": [
                ["key_data", "ONE"],
                ["key_tab"],
                ["key_data", "TWO"],
                ["key_backtab"],
                ["key_home"],
            ],
        },
        {
            "name": "erase_input",
            "ops": [
                ["key_data", "ONE"],
                ["key_tab"],
                ["key_data", "TWO"],
                ["key_eraseinput"],
                ["enter", ""],
            ],
        },
        {
            "name": "insert_mode_and_enter",
            "ops": [
                ["key_data", "AC"],
                ["key_curleft"],
                ["key_ins_data", "B"],
                ["enter", ""],
            ],
        },
        {
            "name": "cursor_movement_and_end",
            "ops": [
                ["key_data", "HELLO"],
                ["set_cursor", 7],
                ["key_curright"],
                ["key_end"],
                ["key_curdown"],
                ["key_curup"],
            ],
        },
        {
            "name": "newline_to_second_row",
            "ops": [
                ["key_data", "ROW0"],
                ["key_newline"],
                ["key_data", "ROW1"],
                ["enter", ""],
            ],
        },
        {
            "name": "paste_multiline",
            "ops": [
                ["paste_data", "LINE1\nLINE2"],
                ["enter", ""],
            ],
        },
    ]

    # Wrap-around field scenario: unprotected field starts at 1915, wraps across 1919->0, ends at protected SF at 5
    wrap_screen = (
        bytes([0xF5, 0xC3])
        + bytes([0x11]) + t0.address_bytes(5) + bytes([0x1D, 0x20]) + ebc("END")
        + bytes([0x11]) + t0.address_bytes(1915) + bytes([0x1D, 0x00, 0x13])
    )
    edit_scenarios.append({
        "name": "wrap_around_field_edit_and_enter",
        "setup_payload": wrap_screen,
        "ops": [
            ["key_data", "ABCDEFG"],
            ["set_cursor", 1918],
            ["key_ins_data", "X"],
            ["key_delete"],
            ["set_cursor", 1],
            ["key_eraseeof"],
            ["enter", ""],
        ],
    })

    # Selector pen scenarios (PR #297):
    #   0: unprotected detectable selection field "?ITEM1" (0x04)
    #  10: protected detectable attention field " ATTN" (0x24)
    #  20: protected detectable ENTER attention field "&GO" (0x24)
    #  30: protected end field (0x20)
    pen_screen = (
        bytes([0xF5, 0xC3])
        + bytes([0x11]) + t0.address_bytes(0) + bytes([0x1D, 0x04]) + ebc("?ITEM1")
        + bytes([0x11]) + t0.address_bytes(10) + bytes([0x1D, 0x24]) + ebc(" ATTN")
        + bytes([0x11]) + t0.address_bytes(20) + bytes([0x1D, 0x24]) + ebc("&GO")
        + bytes([0x11]) + t0.address_bytes(30) + bytes([0x1D, 0x20])
    )
    edit_scenarios.append({
        "name": "selector_pen_select_toggle_and_attention",
        "setup_payload": pen_screen,
        "ops": [
            ["selector_pen", 2],   # '?' -> '>', MDT on, no AID
            ["selector_pen", 12],  # ' ' attention -> sends 0x7E with modified field
        ],
    })
    edit_scenarios.append({
        "name": "selector_pen_deselect_and_ampersand_enter",
        "setup_payload": pen_screen,
        "ops": [
            ["selector_pen", 2],   # '?' -> '>'
            ["selector_pen", 2],   # '>' -> '?', MDT off
            ["selector_pen", 22],  # '&' attention -> sends 0x7D (ENTER)
        ],
    })

    for sc in edit_scenarios:
        t, sent = make_tnz(Tnz)
        setup_bytes = sc.get("setup_payload", base_screen)
        t._proc3270ds(setup_bytes)
        for op in sc["ops"]:
            cmd = op[0]
            if cmd == "key_data":
                t.key_data(op[1])
            elif cmd == "key_ins_data":
                t.key_ins_data(op[1])
            elif cmd == "key_tab":
                t.key_tab()
            elif cmd == "key_backtab":
                t.key_backtab()
            elif cmd == "key_curleft":
                t.key_curleft()
            elif cmd == "key_curright":
                t.key_curright()
            elif cmd == "key_curup":
                t.key_curup()
            elif cmd == "key_curdown":
                t.key_curdown()
            elif cmd == "key_backspace":
                t.key_backspace()
            elif cmd == "key_delete":
                t.key_delete()
            elif cmd == "key_eraseeof":
                t.key_eraseeof()
            elif cmd == "key_eraseinput":
                t.key_eraseinput()
            elif cmd == "key_home":
                t.key_home()
            elif cmd == "key_end":
                t.key_end()
            elif cmd == "key_newline":
                t.key_newline()
            elif cmd == "paste_data":
                t.paste_data(op[1])
            elif cmd == "set_cursor":
                t.set_cursor_address(op[1])
            elif cmd == "selector_pen":
                t.selector_pen(op[1])
            elif cmd == "enter":
                t.enter(op[1])
            else:
                raise ValueError(f"Unknown op: {cmd}")

        vectors["editing"].append({
            "name": sc["name"],
            "setup_payload_hex": setup_bytes.hex(),
            "ops": sc["ops"],
            "curadd": t.curadd,
            "scrstr": t.scrstr(0, 102),
            "sent_hex": [s.hex() for s in sent],
        })

    # 5. WSF and Read Buffer / Read Modified scenarios
    wsf_scenarios = [
        {
            "name": "wsf_erase_reset",
            "setup": [base_screen],
            "payload": wrap_wsf(bytes([0x03, 0x00])),
            "slice_start": 0,
            "slice_end": 20,
        },
        {
            "name": "wsf_set_reply_mode_character",
            "setup": [],
            "payload": wrap_wsf(bytes([0x09, 0x00, 0x02, 0x41, 0x42])),
            "slice_start": 0,
            "slice_end": 10,
        },
        {
            "name": "wsf_outbound_3270ds_write",
            "setup": [],
            "payload": wrap_wsf(
                bytes([0x40, 0x00, 0xF5, 0xC2, 0x11])
                + a0 + bytes([0x1D, 0x20]) + ebc("WSF-OK")
            ),
            "slice_start": 0,
            "slice_end": 12,
        },
        {
            "name": "wsf_read_partition_rm",
            "setup": [
                bytes([0xF5, 0xC3])
                + bytes([0x11]) + a0 + bytes([0x1D, 0x01]) + ebc("MOD")
                + bytes([0x11]) + a6 + bytes([0x1D, 0x20])
            ],
            "payload": wrap_wsf(bytes([0x01, 0x00, 0xF6])),
            "slice_start": 0,
            "slice_end": 10,
        },
        {
            "name": "cmd_read_buffer",
            "setup": [
                bytes([0xF5, 0xC3])
                + bytes([0x11]) + a0 + bytes([0x1D, 0x20]) + ebc("HI")
                + bytes([0x11]) + a6 + bytes([0x1D, 0x00, 0x13]) + ebc("OK")
            ],
            "payload": bytes([0xF2]),
            "slice_start": 0,
            "slice_end": 10,
        },
        {
            "name": "cmd_read_modified",
            "setup": [
                bytes([0xF5, 0xC3])
                + bytes([0x11]) + a0 + bytes([0x1D, 0x01]) + ebc("CHG")
                + bytes([0x11]) + a6 + bytes([0x1D, 0x20])
            ],
            "payload": bytes([0xF6]),
            "slice_start": 0,
            "slice_end": 10,
        },
        {
            "name": "wsf_concatenated_multi_sf",
            "setup": [],
            "payload": (
                bytes([0xF3])
                + (lambda sf1, sf2: (len(sf1) + 2).to_bytes(2, "big") + sf1 + (len(sf2) + 2).to_bytes(2, "big") + sf2)(
                    bytes([0x09, 0x00, 0x02, 0x41, 0x42]),
                    bytes([0x40, 0x00, 0xF5, 0xC2, 0x11]) + a0 + bytes([0x1D, 0x20]) + ebc("BOTH"),
                )
            ),
            "slice_start": 0,
            "slice_end": 10,
        },
    ]

    for sc in wsf_scenarios:
        t, sent = make_tnz(Tnz)
        for p in sc["setup"]:
            t._proc3270ds(p)
        sent.clear()
        t._proc3270ds(sc["payload"])
        s, e = sc["slice_start"], sc["slice_end"]
        vectors["wsf"].append({
            "name": sc["name"],
            "setup_hex": [p.hex() for p in sc["setup"]],
            "payload_hex": sc["payload"].hex(),
            "slice_start": s,
            "slice_end": e,
            "curadd": t.curadd,
            "reply_cattrs_hex": bytes(getattr(t, "_Tnz__reply_cattrs", b"")).hex(),
            "plane_dc_hex": bytes(t.plane_dc[s:e]).hex(),
            "sent_hex": [x.hex() for x in sent],
        })

    # 6. DDM structured field scenarios
    # Note: wrap_wsf prepends the 2-byte SF length prefix, so sf_body[0:3] is the 3-byte DDM ID,
    # sf_body[12] is upload flag (0=download, 1=upload), sf_body[24]=3, sf_body[26:33]="FT:MSG ".
    ddm_open_msg = bytearray(33)
    ddm_open_msg[0:3] = bytes([0xD0, 0x00, 0x12])
    ddm_open_msg[12] = 0  # download
    ddm_open_msg[24] = 3
    ddm_open_msg[26:33] = b"FT:MSG "

    msg_payload = b"TRANS03 File transfer complete"
    ddm_data_msg = (
        bytes([0xD0, 0x47, 0x04, 0xC0, 0x80, 0x61])
        + (len(msg_payload) + 5).to_bytes(2, "big")
        + msg_payload
    )
    ddm_close = bytes([0xD0, 0x41, 0x12])
    ddm_set_cursor = bytes([0xD0, 0x45, 0x11])

    ddm_scenarios = [
        {
            "name": "ddm_set_cursor_not_open",
            "payloads": [wrap_wsf(ddm_set_cursor)],
        },
        {
            "name": "ddm_open_msg_data_close",
            "payloads": [
                wrap_wsf(bytes(ddm_open_msg)),
                wrap_wsf(ddm_data_msg),
                wrap_wsf(ddm_close),
            ],
        },
    ]

    for sc in ddm_scenarios:
        t, sent = make_tnz(Tnz)
        t.ddmrecv = True
        t._Tnz__indsfile = io.BytesIO()
        for p in sc["payloads"]:
            t._proc3270ds(p)
        vectors["ddm"].append({
            "name": sc["name"],
            "payloads_hex": [p.hex() for p in sc["payloads"]],
            "sent_hex": [x.hex() for x in sent],
        })

    return vectors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--tnz-path",
        help="Path to a local checkout of https://github.com/IBM/tnz",
    )
    parser.add_argument(
        "--out",
        default=os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "testdata",
            "golden_vectors.json",
        ),
        help="Output JSON path (default: testdata/golden_vectors.json)",
    )
    args = parser.parse_args()

    if args.tnz_path:
        sys.path.insert(0, os.path.abspath(args.tnz_path))

    import tnz as tnz_pkg
    from tnz.tnz import Tnz, bit6

    version = getattr(tnz_pkg, "__version__", "unknown")
    vectors = generate(Tnz, bit6, version)

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(vectors, f, indent=2)
        f.write("\n")

    print(f"Wrote golden vectors (Python tnz {version}) to {args.out}")


if __name__ == "__main__":
    main()
