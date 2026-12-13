from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any

from app.core.config import get_settings


class YaraManager:
    """Compiles, caches, and hot-reloads recursive YARA rulesets (including YARA-Forge & custom SOC rules)."""

    def __init__(self, rules_dir: str | None = None) -> None:
        self._lock = RLock()
        self._rules_dir = Path(rules_dir or get_settings().YARA_RULES_DIR)
        self._compiled: Any = None
        self._engine: str = "uninitialized"
        self._rule_files: list[str] = []
        self._compile_errors: list[str] = []
        self._last_loaded_at: str | None = None
        self.reload()

    def reload(self) -> dict[str, Any]:
        with self._lock:
            self._rules_dir = Path(get_settings().YARA_RULES_DIR)
            self._compile_errors = []
            self._compiled = None
            yar_files: list[Path] = []
            if self._rules_dir.exists():
                yar_files = sorted(
                    list(self._rules_dir.rglob("*.yar")) + list(self._rules_dir.rglob("*.yara"))
                )
            self._rule_files = [str(p.relative_to(self._rules_dir)) for p in yar_files] if yar_files else []
            self._last_loaded_at = datetime.now(timezone.utc).isoformat()

            if not yar_files:
                self._engine = "fallback"
                return self.stats()

            try:
                import yara

                filepaths = {f"ns_{i}_{p.stem}": str(p) for i, p in enumerate(yar_files)}
                self._compiled = yara.compile(filepaths=filepaths)
                self._engine = "yara-python"
            except ImportError:
                self._engine = "fallback"
            except Exception as exc:
                self._compile_errors.append(str(exc))
                # Attempt per-file resilient compile so one bad community rule never breaks all rules
                try:
                    import yara

                    good_files: dict[str, str] = {}
                    for i, p in enumerate(yar_files):
                        try:
                            yara.compile(filepath=str(p))
                            good_files[f"ns_{i}_{p.stem}"] = str(p)
                        except Exception as file_exc:
                            self._compile_errors.append(f"{p.name}: {file_exc}")
                    if good_files:
                        self._compiled = yara.compile(filepaths=good_files)
                        self._engine = "yara-python"
                    else:
                        self._engine = "fallback"
                except Exception:
                    self._engine = "fallback"

            return self.stats()

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "engine": self._engine,
                "rules_dir": str(self._rules_dir),
                "rule_file_count": len(self._rule_files),
                "rule_files": self._rule_files[:50],
                "compile_errors": self._compile_errors[:20],
                "last_loaded_at": self._last_loaded_at,
            }

    def scan(self, data: bytes) -> list[dict[str, Any]]:
        with self._lock:
            compiled = self._compiled
            engine = self._engine

        if engine == "yara-python" and compiled is not None:
            indicators: list[dict[str, Any]] = []
            try:
                matches = compiled.match(data=data, timeout=10)
                for m in matches:
                    meta = dict(m.meta) if m.meta else {}
                    indicators.append(
                        {
                            "severity": meta.get("severity", "suspicious"),
                            "category": meta.get("category", "Pattern Matching"),
                            "title": f"YARA Match: {m.rule}",
                            "description": meta.get("description", f"Matched YARA rule {m.rule}"),
                            "mitre_tactic": meta.get("mitre_tactic"),
                            "mitre_technique": meta.get("mitre_technique"),
                            "score_weight": int(meta.get("score", 35)),
                            "source": "yara",
                            "evidence": {
                                "rule": m.rule,
                                "namespace": m.namespace,
                                "family": meta.get("family"),
                                "tags": list(m.tags),
                            },
                        }
                    )
                return indicators
            except Exception:
                pass

        return self._fallback_scan(data)

    @staticmethod
    def _fallback_scan(data: bytes) -> list[dict[str, Any]]:
        """Built-in baseline SOC matcher used when libyara is unavailable in local dev."""
        indicators: list[dict[str, Any]] = []
        lower = data.lower()

        if b"x5o!p%@ap[4\\pzx54(p^)7cc)7}$eicar-standard-antivirus-test-file!$h+h*" in lower:
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Pattern Matching",
                    "title": "YARA Match: EICAR_Test_File",
                    "description": "Standard EICAR Anti-Malware Test File",
                    "mitre_tactic": "Execution",
                    "mitre_technique": "T1204",
                    "score_weight": 85,
                    "source": "yara",
                    "evidence": {"rule": "EICAR_Test_File", "family": "EICAR.Test"},
                }
            )

        if b"powershell" in lower and (
            b"-encodedcommand" in lower
            or b"-enc " in lower
            or b"frombase64string" in lower
            or (b"-windowstyle hidden" in lower and b"executionpolicy bypass" in lower)
        ):
            indicators.append(
                {
                    "severity": "suspicious",
                    "category": "Execution",
                    "title": "YARA Match: Suspicious_PowerShell_Encoded_Command",
                    "description": "Detects obfuscated or encoded PowerShell execution patterns",
                    "mitre_tactic": "Execution",
                    "mitre_technique": "T1059.001",
                    "score_weight": 35,
                    "source": "yara",
                    "evidence": {"rule": "Suspicious_PowerShell_Encoded_Command"},
                }
            )

        inj_apis = [
            b"VirtualAllocEx",
            b"WriteProcessMemory",
            b"CreateRemoteThread",
            b"NtUnmapViewOfSection",
            b"QueueUserAPC",
        ]
        if data.startswith(b"MZ") and sum(1 for api in inj_apis if api in data) >= 3:
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Defense Evasion",
                    "title": "YARA Match: Windows_Process_Injection_APIs",
                    "description": "Contains classic Windows process injection API import strings",
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": "T1055",
                    "score_weight": 45,
                    "source": "yara",
                    "evidence": {"rule": "Windows_Process_Injection_APIs"},
                }
            )

        if b"software\\microsoft\\windows\\currentversion\\run" in lower:
            indicators.append(
                {
                    "severity": "suspicious",
                    "category": "Installation/Persistence",
                    "title": "YARA Match: Suspicious_Persistence_Registry_Run",
                    "description": "References Windows Registry Run persistence keys",
                    "mitre_tactic": "Persistence",
                    "mitre_technique": "T1547.001",
                    "score_weight": 25,
                    "source": "yara",
                    "evidence": {"rule": "Suspicious_Persistence_Registry_Run"},
                }
            )

        if (b"upx0" in lower and b"upx1" in lower) or b"upx!" in lower:
            indicators.append(
                {
                    "severity": "informative",
                    "category": "Anti-Reverse Engineering",
                    "title": "YARA Match: UPX_Packed_Binary",
                    "description": "Binary appears to be packed with UPX",
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": "T1027.002",
                    "score_weight": 15,
                    "source": "yara",
                    "evidence": {"rule": "UPX_Packed_Binary"},
                }
            )

        if any(k in lower for k in (b"autoopen", b"document_open", b"workbook_open")) and any(
            e in lower for e in (b"wscript.shell", b"createobject", b"cmd.exe", b"powershell")
        ):
            indicators.append(
                {
                    "severity": "malicious",
                    "category": "Execution",
                    "title": "YARA Match: Office_Macro_AutoExec_Suspicious",
                    "description": "Office document or script containing auto-execution macro triggers with shell execution",
                    "mitre_tactic": "Execution",
                    "mitre_technique": "T1204.002",
                    "score_weight": 50,
                    "source": "yara",
                    "evidence": {"rule": "Office_Macro_AutoExec_Suspicious"},
                }
            )

        return indicators


yara_manager = YaraManager()
