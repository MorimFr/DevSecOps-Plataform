"""Workspace inventory: applicability and the coverage plan of every adapter (COVERAGE-MATRIX).

Runs in the worker on untrusted content, so it only *reads*: regular files are opened with
``O_NOFOLLOW | O_NONBLOCK`` after an ``lstat``, symlinks are never followed, and contents are only
matched against fixed byte patterns (no parser of repository formats). Every count is a number:
the inventory never keeps a path or a piece of content beyond the walk.

Detected:

* programming languages, by extension (section 3 of the matrix);
* dependency manifests and lockfiles, by file name, including the cases the matrix marks
  ``REDUCED``/``UNAVAILABLE`` (``package.json`` without a lockfile, unpinned ``requirements``
  entries, ``pom.xml``, Gradle without a lockfile, ``.csproj`` without a lockfile, Java archives);
* IaC types, by name and by a bounded look at YAML/JSON content (section 4);
* *signals*: repository content that steers a tool (inline suppressions such as ``nosemgrep``,
  ``gitleaks:allow``, ``checkov:skip``, ``NOSONAR``, and tool configuration or ignore files). The
  platform never uses them as configuration (ADR-018); they are counted so the report shows them;
* content a clone never fetches (SECURITY section 5.2): submodules declared in a root
  ``.gitmodules`` and Git LFS pointer files, counted so the report says they were not analysed.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from dsp_common.contracts import InventorySummary

LANGUAGES: Final[dict[str, str]] = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".vue": "javascript",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".go": "go",
    ".php": "php",
    ".cs": "csharp",
    ".vb": "vbnet",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".rb": "ruby",
    ".rs": "rust",
    ".scala": "scala",
    ".swift": "swift",
    ".cls": "apex",
    ".trigger": "apex",
    ".dart": "dart",
    ".lua": "lua",
    ".ml": "ocaml",
    ".mli": "ocaml",
    ".sol": "solidity",
    ".sh": "bash",
    ".bash": "bash",
    ".r": "r",
    ".jl": "julia",
    ".clj": "clojure",
    ".cljs": "clojure",
    ".cljc": "clojure",
    ".ex": "elixir",
    ".exs": "elixir",
    ".html": "html",
    ".htm": "html",
    ".css": "css",
    ".scss": "css",
    ".less": "css",
    ".xml": "xml",
    ".as": "flex",
}

# Dependency files (COVERAGE-MATRIX section 5). Keys are coverage subjects.
LOCKFILES: Final[dict[str, str]] = {
    "package-lock.json": "npm-lockfile",
    "npm-shrinkwrap.json": "npm-lockfile",
    "yarn.lock": "npm-lockfile",
    "pnpm-lock.yaml": "npm-lockfile",
    "bun.lock": "npm-lockfile",
    "poetry.lock": "python-lockfile",
    "pipfile.lock": "python-lockfile",
    "uv.lock": "python-lockfile",
    "go.mod": "go-modules",
    "packages.lock.json": "dotnet-lockfile",
    "packages.config": "dotnet-lockfile",
    "composer.lock": "php-composer",
    "gemfile.lock": "ruby-bundler",
    "cargo.lock": "rust-cargo",
    "pubspec.lock": "dart-pub",
    "podfile.lock": "swift-cocoapods",
    "package.resolved": "swift-spm",
    "mix.lock": "elixir-mix",
    "conan.lock": "cpp-conan",
    "manifest.toml": "julia",
    "pom.xml": "java-maven-pom",
}
NPM_MANIFEST: Final = "package.json"
GRADLE_BUILD: Final = frozenset({"build.gradle", "build.gradle.kts"})
JAVA_ARCHIVES: Final = frozenset({".jar", ".war", ".ear"})
_REQUIREMENTS: Final = re.compile(r"^requirements[\w.-]*\.(?:txt|in)$")
_PINNED_REQUIREMENT: Final = re.compile(
    rb"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?\s*===?\s*[^\s;,]+"
)

YAML_EXT: Final = frozenset({".yaml", ".yml"})
JSON_EXT: Final = frozenset({".json", ".template"})
IAC_NAMES: Final[dict[str, str]] = {
    "chart.yaml": "helm",
    "chart.yml": "helm",
    "kustomization.yaml": "kustomize",
    "kustomization.yml": "kustomize",
    "kustomization": "kustomize",
    "serverless.yml": "serverless",
    "serverless.yaml": "serverless",
    "cdk.json": "aws-cdk",
    ".gitlab-ci.yml": "gitlab-ci",
    "bitbucket-pipelines.yml": "bitbucket-pipelines",
    "azure-pipelines.yml": "azure-pipelines",
    "azure-pipelines.yaml": "azure-pipelines",
}

# Repository files that would configure or silence a tool if it read them (ADR-018).
CONFIG_SIGNALS: Final[dict[str, str]] = {
    ".gitleaks.toml": "gitleaks-config-file",
    ".gitleaksignore": "gitleaks-ignore-file",
    ".semgrepignore": "semgrep-ignore-file",
    ".semgrep.yml": "semgrep-config-file",
    ".trivyignore": "trivy-ignore-file",
    ".trivyignore.yaml": "trivy-ignore-file",
    "trivy.yaml": "trivy-config-file",
    ".checkov.yaml": "checkov-config-file",
    ".checkov.yml": "checkov-config-file",
    "sonar-project.properties": "sonar-config-file",
}
INLINE_SIGNALS: Final[tuple[tuple[str, re.Pattern[bytes]], ...]] = (
    ("nosemgrep", re.compile(rb"nosemgrep|nosem\b")),
    ("gitleaks-allow", re.compile(rb"gitleaks:allow")),
    ("checkov-skip", re.compile(rb"checkov:skip=")),
    ("nosonar", re.compile(rb"NOSONAR")),
    ("trivy-ignore", re.compile(rb"trivy:ignore:")),
)

_CFN: Final = re.compile(rb"AWSTemplateFormatVersion|[\"']?Type[\"']?\s*:\s*[\"']?AWS::")
_ARM: Final = re.compile(rb"schema\.management\.azure\.com/schemas/[^\"']*deploymentTemplate")
_K8S_API: Final = re.compile(rb"(?m)^[\"']?apiVersion[\"']?\s*:")
_K8S_KIND: Final = re.compile(rb"(?m)^[\"']?kind[\"']?\s*:")
_ANSIBLE: Final = re.compile(rb"(?m)^-\s+(?:hosts|import_playbook)\s*:")
_ANSIBLE_TASKS: Final = re.compile(rb"(?m)^\s+(?:tasks|roles)\s*:")
_TF_MODULE_SOURCE: Final = re.compile(rb"(?m)^\s*source\s*=\s*\"([^\"]{1,512})\"")

SNIFF_BYTES: Final = 64 * 1024  # YAML/JSON/HCL type detection
SIGNAL_BYTES: Final = 2 * 1024 * 1024  # inline suppression markers per file
# A Git LFS pointer starts with this line (git-lfs specification, "spec/v1"); pointers are < 1 KiB.
LFS_POINTER: Final = b"version https://git-lfs.github.com/spec/v1\n"
LFS_POINTER_MAX_BYTES: Final = 1024
_SUBMODULE: Final = re.compile(rb"(?m)^\s*\[submodule\s")
BINARY_SNIFF: Final = 8 * 1024
# Files Gitleaks is told to skip (--max-target-megabytes): counted so coverage says so.
GITLEAKS_MAX_MB: Final = 50
# Source files Semgrep is told to skip (--max-target-bytes): counted so coverage says so.
SEMGREP_MAX_TARGET_BYTES: Final = 5_000_000


@dataclass(slots=True)
class Inventory:
    files: int = 0
    bytes: int = 0
    text_files: int = 0
    oversized_text_files: int = 0
    large_source_files: int = 0
    extensions: dict[str, int] = field(default_factory=dict)
    languages: dict[str, int] = field(default_factory=dict)
    ecosystems: dict[str, int] = field(default_factory=dict)
    iac: dict[str, int] = field(default_factory=dict)
    signals: dict[str, int] = field(default_factory=dict)

    @property
    def subjects(self) -> dict[str, int]:
        """Languages and IaC types together (coarse subjects of the test adapters)."""
        return {**self.languages, **self.iac}

    def has_extension(self, extensions: frozenset[str]) -> bool:
        return any(ext in self.extensions for ext in extensions)

    def summary(self) -> InventorySummary:
        return InventorySummary(
            files=self.files,
            bytes=self.bytes,
            text_files=self.text_files,
            languages=dict(sorted(self.languages.items())[:64]),
            ecosystems=dict(sorted(self.ecosystems.items())[:64]),
            iac=dict(sorted(self.iac.items())[:32]),
            signals=dict(sorted(self.signals.items())[:32]),
        )


def _bump(counter: dict[str, int], key: str, n: int = 1) -> None:
    counter[key] = counter.get(key, 0) + n


def _read_head(path: str, limit: int) -> bytes:
    """At most ``limit`` bytes of a regular file, never following a link or blocking on a FIFO."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return b""
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return b""
        chunks: list[bytes] = []
        left = limit
        while left > 0:
            chunk = os.read(fd, min(left, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            left -= len(chunk)
        return b"".join(chunks)
    except OSError:
        return b""
    finally:
        os.close(fd)


@dataclass(slots=True)
class _Walk:
    npm_manifest_dirs: set[str] = field(default_factory=set)
    npm_lock_dirs: set[str] = field(default_factory=set)
    gradle_dirs: set[str] = field(default_factory=set)
    gradle_lock_dirs: set[str] = field(default_factory=set)
    csproj_dirs: set[str] = field(default_factory=set)
    dotnet_lock_dirs: set[str] = field(default_factory=set)


def _classify_dependency(inv: Inventory, walk: _Walk, rel_dir: str, name: str, path: str) -> None:
    lower = name.lower()
    subject = LOCKFILES.get(lower)
    if subject is not None:
        _bump(inv.ecosystems, subject)
        if subject == "npm-lockfile":
            walk.npm_lock_dirs.add(rel_dir)
        if subject == "dotnet-lockfile":
            walk.dotnet_lock_dirs.add(rel_dir)
        return
    if lower == NPM_MANIFEST:
        walk.npm_manifest_dirs.add(rel_dir)
    elif lower in GRADLE_BUILD:
        walk.gradle_dirs.add(rel_dir)
    elif lower.endswith("gradle.lockfile"):
        _bump(inv.ecosystems, "java-gradle-lockfile")
        walk.gradle_lock_dirs.add(rel_dir)
    elif lower.endswith(".sbt.lock"):
        _bump(inv.ecosystems, "scala-sbt-lockfile")
    elif lower.endswith((".deps.json", "packages.props")):
        _bump(inv.ecosystems, "dotnet-lockfile")
        walk.dotnet_lock_dirs.add(rel_dir)
    elif lower.endswith(".csproj"):
        walk.csproj_dirs.add(rel_dir)
    elif _REQUIREMENTS.match(lower):
        _bump(inv.ecosystems, "python-requirements")
        if _has_unpinned_requirement(_read_head(path, SIGNAL_BYTES)):
            _bump(inv.ecosystems, "python-requirements-unpinned")
    elif os.path.splitext(lower)[1] in JAVA_ARCHIVES:
        _bump(inv.ecosystems, "java-archives")


def _has_unpinned_requirement(content: bytes) -> bool:
    for raw in content.splitlines():
        line = raw.split(b"#", 1)[0].strip()
        if not line or line.startswith((b"-", b"--")):
            continue  # options (-r, -c, --hash...) and comments
        if not _PINNED_REQUIREMENT.match(line):
            return True
    return False


def _classify_iac(inv: Inventory, rel_path: str, name: str, path: str) -> None:
    lower = name.lower()
    ext = os.path.splitext(lower)[1]
    named = IAC_NAMES.get(lower)
    if named is not None:
        _bump(inv.iac, named)
        return
    if lower == "dockerfile" or lower.startswith("dockerfile.") or lower.endswith(".dockerfile"):
        _bump(inv.iac, "dockerfile")
        return
    if lower == "containerfile":
        _bump(inv.iac, "dockerfile")
        return
    if ext == ".tf":
        _bump(inv.iac, "terraform")
        content = _read_head(path, SNIFF_BYTES)
        for match in _TF_MODULE_SOURCE.finditer(content):
            source = match.group(1)
            if not source.startswith((b"./", b"../")):
                _bump(inv.iac, "terraform-remote-module")
        return
    if ext == ".bicep":
        _bump(inv.iac, "bicep")
        return
    if ext in YAML_EXT and "/.github/workflows/" in f"/{rel_path}":
        _bump(inv.iac, "github-actions")
        return
    if ext in YAML_EXT or ext in JSON_EXT:
        content = _read_head(path, SNIFF_BYTES)
        if _CFN.search(content):
            _bump(inv.iac, "cloudformation")
        elif ext in JSON_EXT and _ARM.search(content):
            _bump(inv.iac, "arm")
        elif ext in YAML_EXT and _K8S_API.search(content) and _K8S_KIND.search(content):
            _bump(inv.iac, "kubernetes")
        elif ext in YAML_EXT and _ANSIBLE.search(content) and _ANSIBLE_TASKS.search(content):
            _bump(inv.iac, "ansible")


def _signals(inv: Inventory, rel_path: str, name: str, path: str, size: int, is_text: bool) -> None:
    config = CONFIG_SIGNALS.get(name.lower())
    if config is not None:
        _bump(inv.signals, config)
    if not is_text:
        return
    if rel_path == ".gitmodules":
        sections = len(_SUBMODULE.findall(_read_head(path, SIGNAL_BYTES)))
        if sections:
            _bump(inv.signals, "git-submodules", sections)
    if size <= LFS_POINTER_MAX_BYTES and _read_head(path, len(LFS_POINTER)) == LFS_POINTER:
        _bump(inv.signals, "lfs-pointers")
    content = _read_head(path, SIGNAL_BYTES)
    for label, pattern in INLINE_SIGNALS:
        hits = len(pattern.findall(content))
        if hits:
            _bump(inv.signals, label, hits)


def build_inventory(src: Path) -> Inventory:
    inv = Inventory()
    walk = _Walk()
    root = str(src)
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
        rel_dir = os.path.relpath(dirpath, root)
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                info = os.lstat(path)
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            inv.files += 1
            inv.bytes += info.st_size
            ext = os.path.splitext(name)[1].lower()
            _bump(inv.extensions, ext)
            is_text = b"\x00" not in _read_head(path, BINARY_SNIFF)
            if is_text:
                inv.text_files += 1
                if info.st_size > GITLEAKS_MAX_MB * 1024 * 1024:
                    inv.oversized_text_files += 1
            language = LANGUAGES.get(ext)
            if language is not None:
                _bump(inv.languages, language)
                if info.st_size > SEMGREP_MAX_TARGET_BYTES:
                    inv.large_source_files += 1
            rel_path = name if rel_dir == "." else f"{rel_dir}/{name}"
            _classify_dependency(inv, walk, rel_dir, name, path)
            _classify_iac(inv, rel_path, name, path)
            _signals(inv, rel_path, name, path, info.st_size, is_text)
    for _ in walk.npm_manifest_dirs - walk.npm_lock_dirs:
        _bump(inv.ecosystems, "npm-manifest-only")
    for _ in walk.gradle_dirs - walk.gradle_lock_dirs:
        _bump(inv.ecosystems, "java-gradle-no-lockfile")
    for _ in walk.csproj_dirs - walk.dotnet_lock_dirs:
        _bump(inv.ecosystems, "dotnet-project-only")
    return inv
