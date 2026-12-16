"""KacaBox Pure-Python BIFF5 & BIFF8 Excel 4.0 (XLM) Macro Parser & Static Evaluator.

Real-world XLM malware droppers (ZLoader, QakBot, Dridex, IcedID, Emotet) frequently
ship as Excel 5.0 / BIFF5 (`Book` stream) files specifically to crash BIFF8-only
deobfuscators (`xlrd2` / `XLMMacroDeobfuscator` asserts `bv >= 80`).

This module parses both BIFF5 (`Book`) and BIFF8 (`Workbook`) OLE2 streams natively:
1. Extracts OLE2 SummaryInformation metadata (`author`, `last_saved_by`, timestamps).
2. Parses `BOUNDSHEET` (0x0085) records accurately for BIFF5 & BIFF8, capturing sheet
   names, visibility (`visible`/`hidden`/`very_hidden`), and sheet type (`worksheet`,
   `excel4_macro_sheet`, `chart`, `vb_module`).
3. Parses `NAME` / `DEFINEDNAME` (0x0018) records to recover built-in auto-execution
   triggers (`Auto_Open`, `Auto_Close`) and their exact `Sheet!ColRow` entry cell.
4. Decompiles BIFF5/BIFF8 RPN (`rgce`) cell formulas and statically evaluates string
   concatenations, cell references, `LEFT`/`MID`/`RIGHT`/`CHAR`, and `FORMULA(expr, dst)`
   dynamic macro writes into a virtual workbook grid.
"""

from __future__ import annotations

import io
import re
import struct
from typing import Any

# Standard Excel / XLM function table (`iftab & 0x7FFF`)
XLM_FUNC_NAMES: dict[int, str] = {
    0x0001: "IF",
    0x0018: "WAIT",
    0x001F: "MID",
    0x0020: "LEN",
    0x0035: "RUN",
    0x0036: "HALT",
    0x004A: "NOW",
    0x0052: "SEARCH",
    0x0060: "FORMULA",
    0x0063: "APP.MINIMIZE",
    0x006E: "EXEC",
    0x006F: "CHAR",
    0x0073: "LEFT",
    0x0074: "RIGHT",
    0x0076: "SET.VALUE",
    0x007D: "ALERT",
    0x0096: "CALL",
    0x00B9: "GET.WORKSPACE",
    0x00C4: "REGISTER",
    0x00E9: "CLOSE",
    0x00FF: "GOTO",
    0x017F: "WORKBOOK.HIDE",
}

# Fixed-arity function table for tFunc (0x21/0x41/0x61)
XLM_FIXED_ARITY: dict[int, int] = {
    0x0018: 1,  # WAIT
    0x001F: 3,  # MID
    0x0020: 1,  # LEN
    0x0035: 1,  # RUN
    0x004A: 0,  # NOW
    0x0063: 1,  # unary
    0x006F: 1,  # CHAR
    0x00E9: 1,  # unary
}

BUILTIN_DEFINED_NAMES: dict[int, str] = {
    0x00: "Consolidate_Area",
    0x01: "Auto_Open",
    0x02: "Auto_Close",
    0x03: "Extract",
    0x04: "Database",
    0x05: "Criteria",
    0x06: "Print_Area",
    0x07: "Print_Titles",
    0x08: "Recorder",
    0x09: "Data_Form",
    0x0A: "Auto_Activate",
    0x0B: "Auto_Deactivate",
    0x0C: "Sheet_Title",
    0x0D: "_FilterDatabase",
}


def col_to_a1(col: int) -> str:
    """Convert 0-based Excel column index to A1 column letters."""
    if col < 0:
        return "A"
    s = ""
    c = col + 1
    while c:
        c, rem = divmod(c - 1, 26)
        s = chr(65 + rem) + s
    return s


def _decode_biff_str_len1(buf: bytes, pos: int, is_biff8: bool) -> tuple[str, int]:
    if pos >= len(buf):
        return "", pos
    cch = buf[pos]
    pos += 1
    if is_biff8:
        if pos >= len(buf):
            return "", pos
        flags = buf[pos]
        pos += 1
        if flags & 0x01:
            txt = buf[pos : pos + cch * 2].decode("utf-16le", errors="ignore")
            pos += cch * 2
        else:
            txt = buf[pos : pos + cch].decode("latin1", errors="ignore")
            pos += cch
        return txt, pos
    txt = buf[pos : pos + cch].decode("latin1", errors="ignore")
    return txt, pos + cch


def _parse_tref3d_target(
    rgce: bytes,
    pos: int,
    is_biff8: bool,
    sheet_names: list[str],
) -> tuple[str | None, int]:
    """Parse a BIFF5 (17-byte) or BIFF8 (6-byte) tRef3d operand starting after opcode."""
    if is_biff8:
        if pos + 6 > len(rgce):
            return None, len(rgce)
        ixti, rw, col_bits = struct.unpack_from("<HHH", rgce, pos)
        col = col_bits & 0x00FF
        sname = sheet_names[ixti] if 0 <= ixti < len(sheet_names) else f"Sheet{ixti + 1}"
        return f"{sname}!{col_to_a1(col)}{rw + 1}", pos + 6

    # BIFF5 tRef3d: ixals(2) + reserved(8) + itabFirst(2) + itabLast(2) + rw(2) + col(1) = 17 bytes
    if pos + 17 > len(rgce):
        return None, len(rgce)
    _ixals = struct.unpack_from("<h", rgce, pos)[0]
    itab_first, _itab_last, rw_bits, col = struct.unpack_from("<HHHB", rgce, pos + 10)
    rw = rw_bits & 0x3FFF
    sname = sheet_names[itab_first] if 0 <= itab_first < len(sheet_names) else f"Sheet{itab_first + 1}"
    return f"{sname}!{col_to_a1(col)}{rw + 1}", pos + 17


def _extract_ole_metadata(data: bytes) -> dict[str, Any]:
    meta_out: dict[str, Any] = {}
    try:
        import olefile

        if not olefile.isOleFile(io.BytesIO(data)):
            return meta_out
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            m = ole.get_metadata()
            for field in (
                "author",
                "last_saved_by",
                "creating_application",
                "title",
                "subject",
                "comments",
                "company",
            ):
                val = getattr(m, field, None)
                if isinstance(val, bytes):
                    val = val.decode("utf-8", errors="ignore").strip("\x00 ")
                if val:
                    meta_out[field] = val
            for dt_field in ("create_time", "last_saved_time"):
                val = getattr(m, dt_field, None)
                if val is not None:
                    meta_out[dt_field] = val.isoformat()
    except Exception:
        pass
    return meta_out


def _decompile_and_eval_rpn(
    rgce: bytes,
    is_biff8: bool,
    current_sheet: str,
    sheet_names: list[str],
    cell_values: dict[str, str],
) -> tuple[str, str | None, tuple[str, str] | None]:
    """Decompile BIFF5/BIFF8 RPN formula to text and statically evaluate simple string/FORMULA expressions.

    Returns:
        (decompiled_formula_str, evaluated_str_or_None, formula_write_tuple(target_cell, written_formula)_or_None)
    """
    stack_expr: list[str] = []
    stack_val: list[str | None] = []
    formula_write: tuple[str, str] | None = None

    pos = 0
    n = len(rgce)
    while pos < n:
        ptg = rgce[pos]
        pos += 1

        if ptg in (0x03, 0x04, 0x05, 0x06, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E):
            op_map = {
                0x03: "+",
                0x04: "-",
                0x05: "*",
                0x06: "/",
                0x08: "&",
                0x09: "<",
                0x0A: "<=",
                0x0B: "=",
                0x0C: ">=",
                0x0D: ">",
                0x0E: "<>",
            }
            op = op_map[ptg]
            b_e = stack_expr.pop() if stack_expr else ""
            a_e = stack_expr.pop() if stack_expr else ""
            b_v = stack_val.pop() if stack_val else None
            a_v = stack_val.pop() if stack_val else None
            stack_expr.append(f"{a_e}{op}{b_e}")
            if ptg == 0x08 and a_v is not None and b_v is not None:
                stack_val.append(a_v + b_v)
            else:
                stack_val.append(None)

        elif ptg in (0x12, 0x13, 0x14):  # unary +, -, %
            a_e = stack_expr.pop() if stack_expr else ""
            _a_v = stack_val.pop() if stack_val else None
            sym = {0x12: "+", 0x13: "-", 0x14: "%"}[ptg]
            stack_expr.append(f"{sym}{a_e}" if ptg != 0x14 else f"{a_e}%")
            stack_val.append(None)

        elif ptg == 0x15:  # tParen
            if stack_expr:
                stack_expr[-1] = f"({stack_expr[-1]})"

        elif ptg == 0x16:  # tMissArg
            stack_expr.append("")
            stack_val.append("")

        elif ptg == 0x17:  # tStr
            s, pos = _decode_biff_str_len1(rgce, pos, is_biff8)
            stack_expr.append(f'"{s}"')
            stack_val.append(s)

        elif ptg == 0x19:  # tAttr
            if pos + 3 > n:
                break
            grbit = rgce[pos]
            wattr = struct.unpack_from("<H", rgce, pos + 1)[0]
            pos += 3
            if grbit & 0x04:  # tAttrChoose
                pos += (wattr + 1) * 2
            elif grbit & 0x10 and stack_expr:  # tAttrSum
                arg = stack_expr.pop()
                stack_val.pop() if stack_val else None
                stack_expr.append(f"SUM({arg})")
                stack_val.append(None)

        elif ptg == 0x1C:  # tErr
            if pos + 1 > n:
                break
            err = rgce[pos]
            pos += 1
            stack_expr.append(f"#ERR({err})")
            stack_val.append(None)

        elif ptg == 0x1D:  # tBool
            if pos + 1 > n:
                break
            bv = bool(rgce[pos])
            pos += 1
            stack_expr.append("TRUE" if bv else "FALSE")
            stack_val.append("TRUE" if bv else "FALSE")

        elif ptg == 0x1E:  # tInt
            if pos + 2 > n:
                break
            iv = struct.unpack_from("<H", rgce, pos)[0]
            pos += 2
            stack_expr.append(str(iv))
            stack_val.append(str(iv))

        elif ptg == 0x1F:  # tNum
            if pos + 8 > n:
                break
            fv = struct.unpack_from("<d", rgce, pos)[0]
            pos += 8
            s = str(int(fv)) if fv.is_integer() and abs(fv) < 1e12 else f"{fv:g}"
            stack_expr.append(s)
            stack_val.append(s)

        elif ptg in (0x24, 0x44, 0x64, 0x2C, 0x4C, 0x6C):  # tRef / tRefN
            ref_size = 4 if is_biff8 else 3
            if pos + ref_size > n:
                break
            if is_biff8:
                rw, col_bits = struct.unpack_from("<HH", rgce, pos)
                col = col_bits & 0x00FF
            else:
                rw_bits, col = struct.unpack_from("<HB", rgce, pos)
                rw = rw_bits & 0x3FFF
            pos += ref_size
            addr = f"{current_sheet}!{col_to_a1(col)}{rw + 1}"
            stack_expr.append(addr)
            stack_val.append(cell_values.get(addr))

        elif ptg in (0x25, 0x45, 0x65, 0x2D, 0x4D, 0x6D):  # tArea / tAreaN
            area_size = 8 if is_biff8 else 6
            if pos + area_size > n:
                break
            pos += area_size
            stack_expr.append("AREA")
            stack_val.append(None)

        elif ptg in (0x3A, 0x5A, 0x7A):  # tRef3d
            addr, pos = _parse_tref3d_target(rgce, pos, is_biff8, sheet_names)
            if addr:
                stack_expr.append(addr)
                stack_val.append(cell_values.get(addr))
            else:
                stack_expr.append("REF3D")
                stack_val.append(None)

        elif ptg in (0x3B, 0x5B, 0x7B):  # tArea3d
            skip = 10 if is_biff8 else 20
            pos = min(n, pos + skip)
            stack_expr.append("AREA3D")
            stack_val.append(None)

        elif ptg in (0x21, 0x41, 0x61):  # tFunc
            if pos + 2 > n:
                break
            iftab = struct.unpack_from("<H", rgce, pos)[0] & 0x7FFF
            pos += 2
            fname = XLM_FUNC_NAMES.get(iftab, f"FUNC_{iftab:04X}")
            arity = XLM_FIXED_ARITY.get(iftab, 1)
            args_e = [stack_expr.pop() if stack_expr else "" for _ in range(arity)][::-1]
            args_v = [stack_val.pop() if stack_val else None for _ in range(arity)][::-1]
            stack_expr.append(f"{fname}({','.join(args_e)})")
            ev: str | None = None
            if fname == "CHAR" and args_v and args_v[0] and args_v[0].isdigit():
                code = int(args_v[0])
                if 0 < code < 256:
                    ev = chr(code)
            elif fname == "MID" and len(args_v) == 3 and all(x is not None for x in args_v):
                try:
                    st = max(0, int(float(args_v[1])) - 1)  # type: ignore[arg-type]
                    ln = int(float(args_v[2]))  # type: ignore[arg-type]
                    ev = (args_v[0] or "")[st : st + ln]
                except Exception:
                    ev = None
            stack_val.append(ev)

        elif ptg in (0x22, 0x42, 0x62):  # tFuncVar
            if pos + 3 > n:
                break
            cargs = rgce[pos] & 0x7F
            iftab = struct.unpack_from("<H", rgce, pos + 1)[0] & 0x7FFF
            pos += 3
            fname = XLM_FUNC_NAMES.get(iftab, f"FUNC_{iftab:04X}")
            args_e = [stack_expr.pop() if stack_expr else "" for _ in range(cargs)][::-1]
            args_v = [stack_val.pop() if stack_val else None for _ in range(cargs)][::-1]
            stack_expr.append(f"{fname}({','.join(args_e)})")

            ev = None
            if fname == "LEFT" and len(args_v) >= 1 and args_v[0] is not None:
                try:
                    cnt = int(float(args_v[1])) if len(args_v) >= 2 and args_v[1] is not None else 1
                    ev = args_v[0][:cnt]
                except Exception:
                    ev = None
            elif fname == "RIGHT" and len(args_v) >= 1 and args_v[0] is not None:
                try:
                    cnt = int(float(args_v[1])) if len(args_v) >= 2 and args_v[1] is not None else 1
                    ev = args_v[0][-cnt:] if cnt > 0 else ""
                except Exception:
                    ev = None
            elif fname == "FORMULA" and len(args_e) >= 2 and args_v[0] is not None:
                formula_write = (args_e[1], args_v[0])
                ev = args_v[0]
            stack_val.append(ev)

        else:
            # Unknown opcode: stop safely without raising
            break

    decompiled = stack_expr[-1] if stack_expr else ""
    evaluated = stack_val[-1] if stack_val else None
    return decompiled, evaluated, formula_write


def parse_biff_xlm_workbook(data: bytes) -> dict[str, Any]:
    """Parse BIFF5 (`Book`) or BIFF8 (`Workbook`) Excel file for metadata, sheets, Auto_Open & XLM formulas."""
    ole_metadata = _extract_ole_metadata(data)
    out: dict[str, Any] = {
        "biff_version": None,
        "ole_metadata": ole_metadata,
        "sheets": [],
        "macro_sheets": [],
        "defined_names": [],
        "auto_open_name": None,
        "auto_open_cell": None,
        "decompiled_formulas": [],
        "evaluated_formula_writes": [],
    }

    try:
        import olefile

        if not olefile.isOleFile(io.BytesIO(data)):
            return out
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            wb_stream: bytes | None = None
            stream_name: str | None = None
            for cand in ("Workbook", "Book"):
                if ole.exists(cand):
                    wb_stream = ole.openstream(cand).read()
                    stream_name = cand
                    break
            if not wb_stream:
                return out
    except Exception:
        return out

    # Detect BIFF5 vs BIFF8 from initial BOF record (0x0809) & stream name
    is_biff8 = stream_name == "Workbook"
    if len(wb_stream) >= 8:
        rid0, _rlen0 = struct.unpack_from("<HH", wb_stream, 0)
        if rid0 == 0x0809:
            ver0 = struct.unpack_from("<H", wb_stream, 4)[0]
            if ver0 == 0x0500:
                is_biff8 = False
            elif ver0 == 0x0600 and stream_name == "Workbook":
                is_biff8 = True
    out["biff_version"] = "BIFF8" if is_biff8 else "BIFF5"

    # Pass 1: Workbook globals -> BOUNDSHEET (0x0085) and NAME (0x0018)
    vis_map = {0: "visible", 1: "hidden", 2: "very_hidden"}
    stype_map = {0x00: "worksheet", 0x01: "excel4_macro_sheet", 0x02: "chart", 0x06: "vb_module"}

    sheets_meta: list[dict[str, Any]] = []
    raw_names: list[bytes] = []
    sst_strings: list[str] = []

    pos = 0
    length = len(wb_stream)
    while pos + 4 <= length:
        rec_id, rec_len = struct.unpack_from("<HH", wb_stream, pos)
        pos += 4
        if pos + rec_len > length:
            break
        body = wb_stream[pos : pos + rec_len]
        pos += rec_len

        if rec_id == 0x000A:  # EOF of workbook globals
            break
        elif rec_id == 0x0085 and len(body) >= 7:
            lb_pos, grbit = struct.unpack_from("<IH", body, 0)
            vis = vis_map.get(grbit & 0x0003, "unknown")
            stype = stype_map.get((grbit >> 8) & 0xFF, "unknown")
            if is_biff8 and len(body) >= 8:
                cch = body[6]
                flags = body[7]
                raw_n = body[8:]
                sname = (
                    raw_n[: cch * 2].decode("utf-16le", errors="ignore")
                    if (flags & 0x01)
                    else raw_n[:cch].decode("latin1", errors="ignore")
                )
            else:
                cch = body[6]
                sname = body[7 : 7 + cch].decode("latin1", errors="ignore")
            sheets_meta.append(
                {
                    "name": sname,
                    "visibility": vis,
                    "sheet_type": stype,
                    "offset": lb_pos,
                }
            )
        elif rec_id == 0x0018 and len(body) >= 14:
            raw_names.append(body)

    sheet_names = [s["name"] for s in sheets_meta]
    out["sheets"] = [
        {"name": s["name"], "visibility": s["visibility"], "sheet_type": s["sheet_type"]}
        for s in sheets_meta
    ]
    out["macro_sheets"] = [s["name"] for s in sheets_meta if s["sheet_type"] == "excel4_macro_sheet"]

    # Decode NAME / DEFINEDNAME records (including Auto_Open / Auto_Close & entry cell)
    for body in raw_names:
        grbit = struct.unpack_from("<H", body, 0)[0]
        cch = body[3]
        cce = struct.unpack_from("<H", body, 4)[0]
        is_builtin = bool(grbit & 0x0020)
        off = 14
        if is_biff8:
            if off >= len(body):
                continue
            nflags = body[off]
            off += 1
            if nflags & 0x01:
                raw_nm = body[off : off + cch * 2]
                off += cch * 2
                nm = BUILTIN_DEFINED_NAMES.get(raw_nm[0], f"Builtin_{raw_nm[0]}") if (is_builtin and cch == 1 and raw_nm) else raw_nm.decode("utf-16le", errors="ignore")
            else:
                raw_nm = body[off : off + cch]
                off += cch
                nm = BUILTIN_DEFINED_NAMES.get(raw_nm[0], f"Builtin_{raw_nm[0]}") if (is_builtin and cch == 1 and raw_nm) else raw_nm.decode("latin1", errors="ignore")
        else:
            raw_nm = body[off : off + cch]
            off += cch
            if is_builtin and cch == 1 and raw_nm:
                nm = BUILTIN_DEFINED_NAMES.get(raw_nm[0], f"Builtin_{raw_nm[0]}")
            else:
                nm = raw_nm.decode("latin1", errors="ignore")

        rgce = body[off : off + cce]
        target_cell: str | None = None
        if rgce and rgce[0] in (0x3A, 0x5A, 0x7A):
            target_cell, _ = _parse_tref3d_target(rgce, 1, is_biff8, sheet_names)

        out["defined_names"].append({"name": nm, "builtin": is_builtin, "target_cell": target_cell})
        if nm.lower() == "auto_open" and not out["auto_open_name"]:
            out["auto_open_name"] = nm
            out["auto_open_cell"] = target_cell

    # Pass 2: Extract static cell values (LABEL, STRING) and FORMULA records from each sheet
    cell_values: dict[str, str] = {}
    raw_formulas: list[tuple[str, str, bytes]] = []  # (sheet_name, cell_addr, rgce)

    for sm in sheets_meta:
        sname = sm["name"]
        p = sm["offset"]
        if p <= 0 or p >= length:
            continue
        last_formula_addr: str | None = None
        while p + 4 <= length:
            rid, rlen = struct.unpack_from("<HH", wb_stream, p)
            p += 4
            if p + rlen > length:
                break
            body = wb_stream[p : p + rlen]
            p += rlen
            if rid == 0x000A:  # EOF of sheet
                break
            if rid == 0x0204 and len(body) >= 8:  # LABEL
                rw, col, _xf, slen = struct.unpack_from("<HHHH", body, 0)
                if is_biff8 and len(body) >= 9:
                    flags = body[8]
                    txt = (
                        body[9 : 9 + slen * 2].decode("utf-16le", errors="ignore")
                        if (flags & 0x01)
                        else body[9 : 9 + slen].decode("latin1", errors="ignore")
                    )
                else:
                    txt = body[8 : 8 + slen].decode("latin1", errors="ignore")
                cell_values[f"{sname}!{col_to_a1(col)}{rw + 1}"] = txt
            elif rid in (0x0006, 0x0406) and len(body) >= 22:  # FORMULA
                rw, col = struct.unpack_from("<HH", body, 0)
                cce = struct.unpack_from("<H", body, 20)[0]
                rgce = body[22 : 22 + cce]
                addr = f"{sname}!{col_to_a1(col)}{rw + 1}"
                last_formula_addr = addr
                raw_formulas.append((sname, addr, rgce))
            elif rid == 0x0207 and last_formula_addr and len(body) >= 2:  # STRING cached formula result
                slen = struct.unpack_from("<H", body, 0)[0]
                if is_biff8 and len(body) >= 3:
                    flags = body[2]
                    txt = (
                        body[3 : 3 + slen * 2].decode("utf-16le", errors="ignore")
                        if (flags & 0x01)
                        else body[3 : 3 + slen].decode("latin1", errors="ignore")
                    )
                else:
                    txt = body[2 : 2 + slen].decode("latin1", errors="ignore")
                cell_values[last_formula_addr] = txt

    # Pass 3: Multi-pass static formula decompilation & FORMULA(expr, dst) grid propagation
    decompiled_lines: list[str] = []
    written_formulas: list[dict[str, str]] = []
    seen_writes: set[tuple[str, str]] = set()

    for _pass in range(2):
        for sname, addr, rgce in raw_formulas:
            expr, ev, fwrite = _decompile_and_eval_rpn(rgce, is_biff8, sname, sheet_names, cell_values)
            if ev is not None and addr not in cell_values:
                cell_values[addr] = ev
            if fwrite:
                dst_cell, dst_val = fwrite
                cell_values[dst_cell] = dst_val
                if (dst_cell, dst_val) not in seen_writes:
                    seen_writes.add((dst_cell, dst_val))
                    written_formulas.append({"target_cell": dst_cell, "formula": dst_val})
            if _pass == 1 and expr:
                decompiled_lines.append(f"{addr}, ={expr}")

    # Append evaluated FORMULA(...) target writes directly as deobfuscated XLM formulas
    for wf in written_formulas:
        line = f"{wf['target_cell']}, {wf['formula']}"
        if line not in decompiled_lines:
            decompiled_lines.append(line)

    out["decompiled_formulas"] = decompiled_lines
    out["evaluated_formula_writes"] = written_formulas
    return out
