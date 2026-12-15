"""Static pre-install audit for third-party Python modules.

This tool NEVER imports, executes, or installs inspected code. Static analysis
is a screening aid, not a sandbox and not a guarantee that code is safe.
"""
from __future__ import annotations
import argparse, ast, hashlib, json, os, sys, time
from dataclasses import asdict, dataclass
from pathlib import Path

MAX_SOURCE_BYTES = 1_000_000
DEFAULT_QUARANTINE = Path("data/plugin_quarantine")
DEFAULT_MANIFEST = Path("data/plugin_approvals.json")
DANGEROUS_CALLS = {
    "eval": ("HIGH", "Dynamic code evaluation"),
    "exec": ("HIGH", "Dynamic code execution"),
    "compile": ("HIGH", "Runtime compilation of code"),
    "__import__": ("HIGH", "Dynamic import"),
    "system": ("HIGH", "Shell command execution"),
    "popen": ("HIGH", "Shell or process execution"),
    "Popen": ("HIGH", "Process creation"),
    "run": ("MEDIUM", "Subprocess execution; inspect arguments"),
    "call": ("MEDIUM", "Subprocess execution; inspect arguments"),
    "check_call": ("MEDIUM", "Subprocess execution; inspect arguments"),
    "check_output": ("MEDIUM", "Subprocess execution; inspect arguments"),
}
SENSITIVE_MODULES = {
    "subprocess": ("HIGH", "Process execution capability"),
    "ctypes": ("HIGH", "Native memory and library access"),
    "pty": ("HIGH", "Pseudo-terminal access"),
    "telnetlib": ("MEDIUM", "Raw network communication"),
    "socket": ("MEDIUM", "Direct network access"),
    "pickle": ("HIGH", "Unsafe object deserialization capability"),
    "marshal": ("HIGH", "Low-level object deserialization capability"),
    "importlib": ("MEDIUM", "Dynamic module loading"),
    "requests": ("MEDIUM", "Outbound network requests"),
    "httpx": ("MEDIUM", "Outbound network requests"),
    "aiohttp": ("MEDIUM", "Outbound network requests"),
    "urllib": ("MEDIUM", "Outbound network requests"),
}
SENSITIVE_ATTRS = {
    ("os", "system"): ("HIGH", "Shell command execution"),
    ("os", "popen"): ("HIGH", "Shell command execution"),
    ("os", "execv"): ("HIGH", "Process replacement"),
    ("os", "execve"): ("HIGH", "Process replacement"),
    ("os", "spawnv"): ("HIGH", "Process creation"),
    ("builtins", "eval"): ("HIGH", "Dynamic code evaluation"),
    ("builtins", "exec"): ("HIGH", "Dynamic code execution"),
    ("pickle", "loads"): ("HIGH", "Unsafe deserialization"),
    ("marshal", "loads"): ("HIGH", "Low-level deserialization"),
}

@dataclass
class Finding:
    severity: str
    code: str
    message: str
    line: int

@dataclass
class AuditReport:
    filename: str
    sha256: str
    status: str
    findings: list[Finding]
    def to_dict(self):
        return {
            "filename": self.filename, "sha256": self.sha256, "status": self.status,
            "findings": [asdict(item) for item in self.findings],
            "note": "Static analysis only; this is not a sandbox or safety guarantee.",
        }

class PluginAuditor(ast.NodeVisitor):
    def __init__(self):
        self.findings = []
        self._seen = set()
        self.import_aliases = {}

    def add(self, severity, code, message, node):
        line = getattr(node, "lineno", 1)
        key = (code, line)
        if key not in self._seen:
            self._seen.add(key)
            self.findings.append(Finding(severity, code, message, line))

    def visit_Import(self, node):
        for item in node.names:
            root = item.name.split(".", 1)[0]
            self.import_aliases[item.asname or root] = root
            if root in SENSITIVE_MODULES:
                sev, msg = SENSITIVE_MODULES[root]
                self.add(sev, "SENSITIVE_IMPORT", f"Import {item.name}: {msg}", node)
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        root = (node.module or "").split(".", 1)[0]
        if root in SENSITIVE_MODULES:
            sev, msg = SENSITIVE_MODULES[root]
            self.add(sev, "SENSITIVE_IMPORT", f"Import from {node.module}: {msg}", node)
        for item in node.names:
            if item.name in {"exec", "eval", "system", "popen", "loads"}:
                self.add("HIGH", "SENSITIVE_SYMBOL", f"Imported sensitive symbol {item.name}", node)
        self.generic_visit(node)

    def dotted_name(self, node):
        if isinstance(node, ast.Name):
            return self.import_aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            parent = self.dotted_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""

    def visit_Call(self, node):
        name = self.dotted_name(node.func)
        leaf = name.rsplit(".", 1)[-1]
        if leaf in DANGEROUS_CALLS:
            sev, msg = DANGEROUS_CALLS[leaf]
            self.add(sev, "SUSPICIOUS_CALL", f"{name}: {msg}", node)
        parts = name.split(".")
        if len(parts) >= 2:
            rule = SENSITIVE_ATTRS.get((parts[0], parts[-1]))
            if rule:
                self.add(rule[0], "SENSITIVE_API", f"{name}: {rule[1]}", node)
        if name.endswith(("send_message", "send_file", "delete_messages")):
            self.add("MEDIUM", "TELEGRAM_ACTION", "Telegram account action; verify intent and permissions", node)
        self.generic_visit(node)

def audit_source(source, filename="<plugin>"):
    raw = source.encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    if len(raw) > MAX_SOURCE_BYTES:
        return AuditReport(filename, digest, "BLOCKED", [
            Finding("HIGH", "SOURCE_TOO_LARGE", f"Source exceeds {MAX_SOURCE_BYTES} bytes", 1)
        ])
    try:
        tree = ast.parse(source, filename=filename)
    except (SyntaxError, ValueError) as exc:
        return AuditReport(filename, digest, "BLOCKED", [
            Finding("HIGH", "SYNTAX_ERROR", str(exc), getattr(exc, "lineno", 1) or 1)
        ])
    visitor = PluginAuditor()
    visitor.visit(tree)
    findings = sorted(visitor.findings, key=lambda x: ({"HIGH": 0, "MEDIUM": 1, "LOW": 2}[x.severity], x.line))
    status = "BLOCKED" if any(x.severity == "HIGH" for x in findings) else ("REVIEW" if findings else "NO_STATIC_FLAGS")
    return AuditReport(filename, digest, status, findings)

def read_source(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Plugin must be a regular, non-symlink file")
    if path.stat().st_size > MAX_SOURCE_BYTES:
        raise ValueError(f"Plugin exceeds {MAX_SOURCE_BYTES} bytes")
    return path.read_text(encoding="utf-8")

def stage_plugin(source_path, quarantine):
    source_path = source_path.expanduser().resolve(strict=True)
    source = read_source(source_path)
    report = audit_source(source, source_path.name)
    if report.status == "BLOCKED":
        raise ValueError("Plugin has blocking findings; it was not staged")
    quarantine.mkdir(parents=True, exist_ok=True, mode=0o700)
    try: os.chmod(quarantine, 0o700)
    except OSError: pass
    target = quarantine / f"{report.sha256[:16]}-{source_path.name}"
    with target.open("x", encoding="utf-8") as handle:
        handle.write(source)
    return target

def save_review(path, manifest_path):
    source = read_source(path)
    report = audit_source(source, path.name)
    if report.status == "BLOCKED":
        raise ValueError("Review denied: blocking findings exist")
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    try: os.chmod(manifest_path.parent, 0o700)
    except OSError: pass
    try: manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except FileNotFoundError: manifest = {}
    if not isinstance(manifest, dict):
        raise ValueError("Review manifest has invalid format")
    manifest[report.sha256] = {
        "filename": path.name, "reviewed_at": int(time.time()),
        "status": report.status,
        "note": "Human review record only; it does not make execution safe.",
    }
    tmp = manifest_path.with_suffix(manifest_path.suffix + ".tmp")
    tmp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(manifest_path)
    return report

def main(argv=None):
    parser = argparse.ArgumentParser(description="Static audit for third-party Heroku modules")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan"); scan.add_argument("file", type=Path)
    stage = sub.add_parser("stage"); stage.add_argument("file", type=Path)
    stage.add_argument("--quarantine", type=Path, default=DEFAULT_QUARANTINE)
    review = sub.add_parser("review"); review.add_argument("file", type=Path)
    review.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            report = audit_source(read_source(args.file), args.file.name)
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
            return 2 if report.status == "BLOCKED" else 0
        if args.command == "stage":
            target = stage_plugin(args.file, args.quarantine)
            print(f"Staged for review (not installed): {target}")
            return 0
        if args.command == "review":
            report = save_review(args.file, args.manifest)
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
            print("Review recorded only. Plugin has NOT been installed or executed.")
            return 0
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 1

if __name__ == "__main__":
    raise SystemExit(main())
