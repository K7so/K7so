"""打包脚本：把源码打成 K7so-智能安全评估平台-vX.Y.Z.zip。

用法:
    python pack.py                 # 用当前版本号
    python pack.py --version 3.7.33

包内顶层是 K7so/ 目录，结构与 v3.7.31 一致。
打包后会自动做一次 md5 核对，确认包里的文件与源码逐个一致。
"""
from __future__ import annotations

import argparse
import hashlib
import re
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT_DIR = Path(r"C:\Users\Administrator\Desktop\work")

# 不进包的东西
SKIP_DIRS = {
    ".git", ".venv", "__pycache__", ".pytest_cache", ".mypy_cache",
    "data", "node_modules", ".idea", ".vscode", ".mono_tmp",
}
SKIP_FILES = {
    ".DS_Store", "Thumbs.db", ".gitignore", "pack.py",
}
SKIP_SUFFIX = (".pyc", ".pyo", ".log", ".jsonl", ".db", ".db-wal", ".db-shm", ".tmp")


def version_of() -> str:
    text = (ROOT / "mono" / "config.py").read_text(encoding="utf-8")
    match = re.search(r'APP_VERSION\s*=\s*"([^"]+)"', text)
    return match.group(1) if match else "0.0.0"


def collect() -> list[Path]:
    files: list[Path] = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if rel.name in SKIP_FILES:
            continue
        if rel.suffix.lower() in SKIP_SUFFIX:
            continue
        files.append(path)
    return files


def md5(path: Path) -> str:
    digest = hashlib.md5()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", default="")
    args = parser.parse_args()

    version = args.version or version_of()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    target = OUT_DIR / f"K7so-智能安全评估平台-v{version}.zip"
    if target.exists():
        target.unlink()

    files = collect()
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in files:
            rel = path.relative_to(ROOT)
            zf.write(path, str(Path("K7so") / rel).replace("\\", "/"))

    # 打包后核对：包里的每个文件跟源码逐个 md5 一致
    source_map = {str(p.relative_to(ROOT)).replace("\\", "/"): md5(p) for p in files}
    with zipfile.ZipFile(target) as zf:
        names = [n for n in zf.namelist() if not n.endswith("/")]
        bad = []
        for name in names:
            rel = name[len("K7so/"):]
            if rel not in source_map:
                bad.append(f"包里有源码没有：{rel}")
                continue
            with zf.open(name) as fh:
                digest = hashlib.md5(fh.read()).hexdigest()
            if digest != source_map[rel]:
                bad.append(f"内容不一致：{rel}")
        missing = set(source_map) - {n[len("K7so/"):] for n in names}

    print(f"包        {target}")
    print(f"文件数    {len(names)}")
    print(f"大小      {target.stat().st_size / 1024 / 1024:.2f} MB")
    if bad:
        print("\n不一致：")
        for item in bad[:20]:
            print("  -", item)
        return 1
    if missing:
        print(f"\n漏了 {len(missing)} 个文件：")
        for item in sorted(missing)[:20]:
            print("  -", item)
        return 1
    print("\n核对通过：包内文件与源码逐个 md5 一致，无缺失、无多余。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
