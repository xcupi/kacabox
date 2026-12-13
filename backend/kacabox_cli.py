#!/usr/bin/env python3
"""KacaBox CLI — Run KacaBox Stage 1 Deep QuickScan directly on any file or archive (with recursive child scan)."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from app.services.quickscan import run_quickscan  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="KacaBox Malware Analysis CLI")
    parser.add_argument("target", help="Path to sample file or archive")
    parser.add_argument("--zip-password", default=None, help="Optional archive password (default: infected)")
    parser.add_argument("--compact", action="store_true", help="Omit raw interesting_strings list")
    parser.add_argument("--analyze-children", action="store_true", default=True, help="Analyze unpacked archive children")
    args = parser.parse_args()

    path = Path(args.target)
    if not path.exists():
        print(f"File not found: {path}", file=sys.stderr)
        sys.exit(1)

    data = path.read_bytes()
    res = run_quickscan(data, path.name, extract_children=True, zip_password=args.zip_password)
    unpacked = res.pop("unpacked_children", []) or []

    children_reports = []
    for cname, cbytes in unpacked:
        if args.analyze_children and not cname.lower().endswith((".gif", ".ico")):
            crep = run_quickscan(cbytes, cname, extract_children=False, zip_password=args.zip_password)
            crep.pop("unpacked_children", None)
            if args.compact and "extracted_iocs" in crep:
                crep["extracted_iocs"].pop("interesting_strings", None)
            children_reports.append(crep)
        else:
            children_reports.append({"filename": cname, "size": len(cbytes)})

    # Cross-artifact C2 & Ransomware decryption: pair sibling PE keys with PCAP streams & encrypted files
    sibling_keys: list[str] = []
    cryptoapi_aes_keys: list[dict[str, str]] = []
    for crep in children_reports:
        pe_deep = (crep.get("static_metadata") or {}).get("pe_deep") or {}
        c2_cfg = pe_deep.get("custom_b64_c2_config") or {}
        for k in c2_cfg.get("candidate_cipher_keys") or []:
            if k not in sibling_keys:
                sibling_keys.append(k)
        capi = pe_deep.get("cryptoapi_ransomware_keys") or {}
        for rk in capi.get("recovered_keys") or []:
            cryptoapi_aes_keys.append(rk)
    if sibling_keys:
        for crep in children_reports:
            pcap = (crep.get("static_metadata") or {}).get("pcap_analysis") or {}
            pstream = pcap.get("http_post_stream") or {}
            hex_blob = pstream.get("decoded_lowercase_first_hex") or pstream.get("decoded_standard_hex")
            if hex_blob:
                raw_ct = bytes.fromhex(hex_blob)
                decrypted_hits = []
                for kstr in sibling_keys:
                    kb = kstr.encode("ascii")
                    for mode in ("sub", "xor"):
                        pt = bytes(
                            ((raw_ct[i] - kb[i % len(kb)]) & 0xFF)
                            if mode == "sub"
                            else (raw_ct[i] ^ kb[i % len(kb)])
                            for i in range(len(raw_ct))
                        )
                        pt_trim = pt.rstrip(b"\x00")
                        if len(pt_trim) >= 8 and all(32 <= b < 127 for b in pt_trim):
                            decrypted_hits.append(
                                {"key": kstr, "mode": mode, "decrypted": pt_trim.decode("ascii")}
                            )
                if decrypted_hits:
                    pstream["cross_artifact_decrypted"] = decrypted_hits

    if cryptoapi_aes_keys:
        try:
            from Crypto.Cipher import AES
            from app.services.analyzers.polyglot_media import ocr_image_bytes

            for (cname, cbytes), crep in zip(unpacked, children_reports):
                if len(cbytes) < 32 or cbytes[:2] in (b"MZ", b"PK") or cbytes[:4] in (b"\x89PNG", b"\x7fELF", b"\xd4\xc3\xb2\xa1"):
                    continue
                if len(cbytes) % 16 != 0:
                    continue
                for rk in cryptoapi_aes_keys:
                    for key_field in ("cryptoapi_sha1_aes256_hex", "cryptoapi_sha1_aes128_hex"):
                        kb = bytes.fromhex(rk[key_field])
                        head = AES.new(kb, AES.MODE_CBC, b"\x00" * 16).decrypt(cbytes[:64])
                        is_direct_img = head.startswith((b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n"))
                        # Unknown-IV CBC JPEG: block 0 is XORed by IV, but block 1+ has JFIF APP1/EXIF or DQT marker
                        is_cbc_jpeg_blk1 = (not is_direct_img) and (
                            b"\xff\xdb\x00" in head[16:64]
                            or b"\xff\xe1" in head[16:64]
                            or b"Exif\x00" in head[16:64]
                        )
                        if is_direct_img or is_cbc_jpeg_blk1:
                            full_pt = bytearray(AES.new(kb, AES.MODE_CBC, b"\x00" * 16).decrypt(cbytes))
                            if is_cbc_jpeg_blk1:
                                full_pt[:16] = bytes.fromhex("ffd8ffe000104a464946000101010048")
                            ext = ".png" if head.startswith(b"\x89PNG\r\n\x1a\n") else ".jpg"
                            ocr_txt = ocr_image_bytes(bytes(full_pt), ext=ext)
                            crep.setdefault("static_metadata", {})["cross_artifact_ransomware_decrypted"] = {
                                "passphrase": rk["passphrase"],
                                "key_type": key_field,
                                "decrypted_type": "PNG" if ext == ".png" else "JPEG",
                                "decrypted_size": len(full_pt),
                                "ocr_text": ocr_txt,
                            }
                            break
                    if "cross_artifact_ransomware_decrypted" in (crep.get("static_metadata") or {}):
                        break
        except Exception:
            pass

    # Cross-artifact PE `.rsrc` TimeDateStamp key-corpus resolver (indexes sibling ZIPs in target's directory)
    for crep in children_reports:
        pe_deep = (crep.get("static_metadata") or {}).get("pe_deep") or {}
        ts_spec = pe_deep.get("rsrc_timestamp_key_spec") or {}
        req_ts = ts_spec.get("required_pe_timestamps") or []
        ct_hex = ts_spec.get("stack_ciphertext_hex") or ""
        if req_ts and ct_hex:
            try:
                import struct as _struct
                import zipfile as _zipfile

                needed = {entry["timestamp"]: entry for entry in req_ts}
                matched_slices: dict[int, bytes] = {}
                matched_names: dict[int, str] = {}
                pwd_b = (args.zip_password or "infected").encode("utf-8")

                def _index_pe_bytes(fname: str, raw: bytes) -> None:
                    if len(raw) < 0x100 or not raw.startswith(b"MZ"):
                        return
                    e_lf = _struct.unpack_from("<I", raw, 0x3C)[0]
                    if e_lf + 24 <= len(raw) and raw[e_lf : e_lf + 4] == b"PE\x00\x00":
                        ts = _struct.unpack_from("<I", raw, e_lf + 8)[0]
                        if ts in needed and ts not in matched_slices:
                            spec = needed[ts]
                            foff = spec["file_offset"]
                            flen = spec["length"]
                            if foff + flen <= len(raw):
                                matched_slices[ts] = raw[foff : foff + flen]
                                matched_names[ts] = fname

                # First check sibling children, then sibling ZIPs in parent directory
                for cname, cbytes in unpacked:
                    _index_pe_bytes(cname, cbytes)
                if len(matched_slices) < len(needed):
                    for sib_zip in sorted(path.parent.glob("*.zip")):
                        if sib_zip == path or len(matched_slices) == len(needed):
                            break
                        try:
                            with _zipfile.ZipFile(sib_zip) as zf:
                                for info in zf.infolist():
                                    if info.is_dir() or info.file_size > 25 * 1024 * 1024:
                                        continue
                                    try:
                                        rb = zf.read(info, pwd=pwd_b if (info.flag_bits & 1) else None)
                                        _index_pe_bytes(f"{sib_zip.name}:{Path(info.filename).name}", rb)
                                    except Exception:
                                        continue
                        except Exception:
                            continue

                if len(matched_slices) == len(needed):
                    key_bin = b"".join(matched_slices[e["timestamp"]] for e in req_ts)
                    ct_b = bytes.fromhex(ct_hex)
                    pt_b = bytes(ct_b[i] ^ key_bin[i % len(key_bin)] for i in range(len(ct_b)))
                    pt_s = pt_b.rstrip(b"\x00").decode("ascii", errors="ignore")
                    ts_spec["corpus_resolved_sources"] = [matched_names[e["timestamp"]] for e in req_ts]
                    ts_spec["recovered_key_hex"] = key_bin.hex()
                    ts_spec["recovered_flag"] = pt_s
            except Exception:
                pass

    # Cross-artifact WASM + companion JS expression-tree pairing
    js_blobs = [(cname, cbytes) for cname, cbytes in unpacked if cname.lower().endswith(".js")]
    if js_blobs:
        from app.services.analyzers.wave6_formats import analyze_wasm_module

        for (cname, cbytes), crep in zip(unpacked, children_reports):
            if cbytes.startswith(b"\x00asm"):
                for jname, jbytes in js_blobs:
                    wres = analyze_wasm_module(cbytes, cname, companion_js=jbytes)
                    if wres.get("recovered_flag"):
                        crep.setdefault("static_metadata", {})["wasm_analysis"] = wres
                        break

    # Cross-artifact DNS-A covert channel PCAP + companion ELF `.so` pairing (e.g., capture.pcap + ChessAI.so)
    pcap_meta_root = (res.get("static_metadata") or {}).get("pcap_analysis") or {}
    if pcap_meta_root.get("dnschess_analysis") and not pcap_meta_root["dnschess_analysis"].get("recovered_flag"):
        from app.services.analyzers.wave7_formats import analyze_dnschess_pcap

        for sib in sorted(path.parent.glob("*.so")):
            try:
                so_bytes = sib.read_bytes()
                paired = analyze_dnschess_pcap(data, path.name, companion_so=so_bytes)
                if paired and paired.get("recovered_flag"):
                    pcap_meta_root["dnschess_analysis"] = paired
                    break
            except Exception:
                pass
    so_blobs = [(cname, cbytes) for cname, cbytes in unpacked if cname.lower().endswith(".so")]
    if so_blobs:
        from app.services.analyzers.wave7_formats import analyze_dnschess_pcap

        for (cname, cbytes), crep in zip(unpacked, children_reports):
            pm = (crep.get("static_metadata") or {}).get("pcap_analysis") or {}
            if pm.get("dnschess_analysis") and not pm["dnschess_analysis"].get("recovered_flag"):
                for _sn, sb in so_blobs:
                    paired = analyze_dnschess_pcap(cbytes, cname, companion_so=sb)
                    if paired and paired.get("recovered_flag"):
                        pm["dnschess_analysis"] = paired
                        break

    res["children_reports"] = children_reports
    if args.compact and "extracted_iocs" in res:
        res["extracted_iocs"].pop("interesting_strings", None)

    print(json.dumps(res, indent=2, default=str))


if __name__ == "__main__":
    main()
