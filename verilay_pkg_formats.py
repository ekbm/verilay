"""Package-list readers added 6-7 Dec 2026, kept apart from verilay_osv_check.py (the no-bloat size limit).

C# / .NET (NuGet) project files, PHP composer.lock (Packagist), and the package lists Verilay can't read yet (so a report
says "Packages not checked" instead of "passing"). verilay_osv_check imports everything here.
"""
import json
import re
from typing import Dict, List, Tuple


def _set_dep(deps, name, version, is_dev):
    key = (name, version)
    prev = deps.get(key)
    deps[key] = (prev and is_dev) if prev is not None else is_dev


# C# / .NET (6 Dec 2026: a C# app's packages were never checked, and the report still said 'passing'). A project file
# names its packages as <PackageReference Include="X" Version="1.2.3" />; an older packages.config as
# <package id="X" version="1.2.3" />; central version files as <PackageVersion Include=... Version=... />. Exact
# versions only (ranges and wildcards like 8.0.* are skipped, as for requirements.txt).
_NUGET_REF = re.compile(r'<Package(?:Reference|Version)\b[^>]*?\bInclude\s*=\s*"([^"]+)"[^>]*?\bVersion\s*=\s*"([^"]+)"', re.I)
_NUGET_REF_CHILD = re.compile(r'<PackageReference\b[^>]*?\bInclude\s*=\s*"([^"]+)"[^>]*?>\s*<Version>\s*([^<\s]+)\s*</Version>', re.I)
_NUGET_CONFIG = re.compile(r'<package\b[^>]*?\bid\s*=\s*"([^"]+)"[^>]*?\bversion\s*=\s*"([^"]+)"', re.I)
_NUGET_EXACT = re.compile(r'^\[?\d+(?:\.\d+){1,3}(?:-[0-9A-Za-z.\-]+)?\]?$')


def _nuget_deps(content: str) -> Dict[Tuple[str, str], bool]:
    deps: Dict[Tuple[str, str], bool] = {}
    for rx in (_NUGET_REF, _NUGET_REF_CHILD, _NUGET_CONFIG):
        for m in rx.finditer(content or ""):
            name, ver = m.group(1).strip(), m.group(2).strip()
            if name and _NUGET_EXACT.match(ver):
                deps[(name, ver.strip("[]"))] = False
    return deps


# PHP (7 Dec 2026: a Laravel app's packages were never checked). composer.lock lists every installed package with its
# exact version ("v11.2.0" or "11.2.0"); packages-dev are development-only.
def _composer_lock_deps(content: str) -> Dict[Tuple[str, str], bool]:
    deps: Dict[Tuple[str, str], bool] = {}
    try:
        data = json.loads(content or "{}")
    except (ValueError, TypeError):
        return deps
    for key, is_dev in (("packages", False), ("packages-dev", True)):
        for pkg in (data.get(key) or []) if isinstance(data, dict) else []:
            if not isinstance(pkg, dict):
                continue
            name, ver = str(pkg.get("name") or "").strip(), str(pkg.get("version") or "").strip()
            if ver[:1] in ("v", "V"):
                ver = ver[1:]
            if name and re.match(r"^\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.\-]+)?$", ver):
                _set_dep(deps, name, ver, is_dev)
    return deps


# Package lists Verilay can't read yet: when one of these is the only package list, the report must say the packages were
# NOT checked (never 'passing'). File name -> what to call it.
UNSUPPORTED_MANIFESTS = {
    "gemfile.lock": "Ruby (Gemfile.lock)", "gemfile": "Ruby (Gemfile)", "go.mod": "Go (go.mod)",
    "cargo.lock": "Rust (Cargo.lock)", "cargo.toml": "Rust (Cargo.toml)",
    "composer.json": "PHP (composer.json, without its composer.lock)", "pom.xml": "Java (pom.xml)", "build.gradle": "Java or Kotlin (build.gradle)",
    "build.gradle.kts": "Kotlin (build.gradle.kts)", "pubspec.lock": "Dart or Flutter (pubspec.lock)",
    "pubspec.yaml": "Dart or Flutter (pubspec.yaml)", "package.resolved": "Swift (Package.resolved)",
    "podfile.lock": "iOS (Podfile.lock)", "mix.lock": "Elixir (mix.lock)",
}


def _composer_has_packages(content) -> bool:
    """True when a composer.json requires packages beyond PHP itself and its extensions (php, ext-*)."""
    try:
        data = json.loads(content or "{}")
        names = list((data.get("require") or {}).keys()) + list((data.get("require-dev") or {}).keys())
        return any(n != "php" and not n.startswith("ext-") for n in names)
    except Exception:
        return True


def unsupported_manifests(files: Dict[str, str]) -> List[str]:
    """Names of package lists in the app that the check can't read yet, e.g. ['Go (go.mod)']. Never raises."""
    try:
        found = []
        for path in files or {}:
            if any(part in ("node_modules", "vendor", ".git") for part in str(path).lower().split("/")):
                continue
            fname = str(path).rsplit("/", 1)[-1].lower()
            label = UNSUPPORTED_MANIFESTS.get(fname)
            if fname == "composer.json" and not _composer_has_packages((files or {}).get(path)):
                continue      # it only says which PHP version to use: no packages to check
            if label and label not in found:
                found.append(label)
        return found
    except Exception:
        return []


