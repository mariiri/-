import os
import json
import hashlib
import datetime
from dataclasses import dataclass, asdict
from typing import Callable, List, Optional


# =========================
# Backend Settings (設定値)
# =========================

# 既定のスキャン対象フォルダ
TARGET_DIR = r"C:\Users\tonik\Desktop\test_set"

# 自作テスト検知に使う文字列
CUSTOM_TEST_STRING = "THIS_IS_TEST_VIRUS"

# EICAR標準テスト文字列（擬似マルウェア判定用）
EICAR_STRING = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

# 最終拡張子がこれらの場合は実行ファイル系として警戒
DANGEROUS_FINAL_EXTS = {
    ".exe", ".dll", ".scr", ".com", ".msi", ".bat", ".cmd", ".ps1",
    ".vbs", ".js", ".jse", ".vbe", ".wsf", ".hta", ".lnk",
}

# 見た目の偽装に使われやすい先頭側拡張子
FAKE_LEADING_EXTS = {
    ".jpg", ".jpeg", ".png", ".gif", ".webp",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".mp3", ".mp4", ".zip", ".rar",
}

# 文字列検知で先頭から読む最大バイト数
MAX_READ_BYTES_FOR_STRING_SCAN = 256 * 1024  # 256KB

# 既定のJSON出力先
OUTPUT_JSON = os.path.join(TARGET_DIR, "scan_results.json")

# 進捗通知用コールバック型
# 引数: (処理済み件数, 総件数, 現在のファイルパス, ステージ名)
ProgressCallback = Callable[[int, int, str, str], None]


# =========================
# Backend Data Structures (データ構造)
# =========================

@dataclass
class Finding:
    # 検出したファイルのフルパス
    path: str
    # ファイルサイズ（bytes）
    size: int
    # SHA-256（計算失敗時はNone）
    sha256: Optional[str]
    # 危険度スコア（0-100）
    risk_score: int
    # 検知理由の一覧
    reasons: List[str]


# =========================
# Backend Utilities (共通処理)
# =========================


def safe_get_size(path: str) -> int:
    """ファイルサイズを返す。失敗時は0。"""
    try:
        return os.path.getsize(path)
    except Exception:
        return 0


def compute_sha256(path: str) -> Optional[str]:
    """ファイルのSHA-256を返す。失敗時はNone。"""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1024 * 1024)  # 1MBずつ読み込む
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def read_head_bytes(path: str, max_bytes: int) -> Optional[bytes]:
    """ファイル先頭を max_bytes だけ読む。失敗時はNone。"""
    try:
        with open(path, "rb") as f:
            return f.read(max_bytes)
    except Exception:
        return None


def split_extensions(filename: str) -> List[str]:
    """ファイル名を拡張子リストへ分解する。例: photo.jpg.exe -> ['.jpg', '.exe']"""
    exts: List[str] = []
    base = filename
    while True:
        base, ext = os.path.splitext(base)
        if not ext:
            break
        exts.insert(0, ext.lower())
    return exts


# =========================
# Backend Detection Logic (検知ロジック)
# =========================


def detect_double_extension(path: str) -> Optional[str]:
    """二重拡張子を検知し、理由文字列を返す。該当なしはNone。"""
    name = os.path.basename(path)
    exts = split_extensions(name)

    # 拡張子が2つ以上ある場合のみ判定する
    if len(exts) >= 2:
        final_ext = exts[-1]
        leading_exts = exts[:-1]

        # 例: photo.jpg.exe（見た目は画像、実体は実行ファイル）
        if final_ext in DANGEROUS_FINAL_EXTS and any(e in FAKE_LEADING_EXTS for e in leading_exts):
            return f"二重拡張子（擬装の可能性）: {''.join(exts)}"

        # 先頭が偽装でなくても、危険拡張子での二重拡張は警戒
        if final_ext in DANGEROUS_FINAL_EXTS:
            return f"二重拡張子（末尾が危険拡張子）: {''.join(exts)}"

    return None


def detect_eicar_string(path: str) -> Optional[str]:
    """EICAR文字列を検知し、理由文字列を返す。"""
    data = read_head_bytes(path, MAX_READ_BYTES_FOR_STRING_SCAN)
    if data is None:
        return None

    needle = EICAR_STRING.encode("ascii", errors="ignore")
    if needle in data:
        return "EICARテスト文字列を検出"

    return None


def detect_custom_test_string(path: str) -> Optional[str]:
    """自作テスト文字列を検知し、理由文字列を返す。"""
    data = read_head_bytes(path, MAX_READ_BYTES_FOR_STRING_SCAN)
    if data is None:
        return None

    needle = CUSTOM_TEST_STRING.encode("utf-8", errors="ignore")
    if needle in data:
        return f"自作テスト文字列を検出: {CUSTOM_TEST_STRING}"

    return None


# =========================
# Backend Scoring (スコア計算)
# =========================


def score_from_reasons(reasons: List[str]) -> int:
    """検知理由の組み合わせから危険度スコアを計算する。"""
    score = 0

    if any("EICAR" in r for r in reasons):
        score += 90

    if any(CUSTOM_TEST_STRING in r for r in reasons):
        score += 80

    if any("二重拡張子" in r for r in reasons):
        score += 60

    # 最終的に0-100へ丸める
    return max(0, min(100, score))


# =========================
# Backend API (外部から呼ぶ関数)
# =========================


def scan_directory(
    target_dir: str,
    progress_callback: Optional[ProgressCallback] = None,
) -> List[Finding]:
    """
    フォルダ配下を再帰的に走査し、検出結果のリストを返す。
    progress_callback を渡すと進捗を通知する。
    """
    findings: List[Finding] = []

    # 1) ファイル収集中を通知
    if progress_callback:
        progress_callback(0, 0, "", "collecting")

    # 2) 対象ファイル一覧を作る
    file_paths: List[str] = []
    for root, _, files in os.walk(target_dir):
        for name in files:
            file_paths.append(os.path.join(root, name))

    total_files = len(file_paths)

    # 3) 走査開始を通知
    if progress_callback:
        progress_callback(0, total_files, "", "scanning")

    # 4) 1ファイルずつ検知
    for index, file_path in enumerate(file_paths, start=1):
        reasons: List[str] = []

        r = detect_double_extension(file_path)
        if r:
            reasons.append(r)

        r = detect_eicar_string(file_path)
        if r:
            reasons.append(r)

        r = detect_custom_test_string(file_path)
        if r:
            reasons.append(r)

        # 理由が1つでもあれば結果として採用
        if reasons:
            findings.append(
                Finding(
                    path=file_path,
                    size=safe_get_size(file_path),
                    sha256=compute_sha256(file_path),
                    risk_score=score_from_reasons(reasons),
                    reasons=reasons,
                )
            )

        # 5) 進捗通知
        if progress_callback:
            progress_callback(index, total_files, file_path, "scanning")

    # 6) 完了通知
    if progress_callback:
        progress_callback(total_files, total_files, "", "done")

    return findings


def sort_findings_by_risk(findings: List[Finding]) -> List[Finding]:
    """危険度スコアの高い順に結果を並べ替える。"""
    return sorted(findings, key=lambda x: x.risk_score, reverse=True)


def save_json(findings: List[Finding], out_path: str, target_dir: Optional[str] = None) -> None:
    """検出結果をJSONファイルとして保存する。"""
    payload = {
        "scanned_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "target_dir": target_dir if target_dir is not None else TARGET_DIR,
        "findings": [asdict(f) for f in findings],
    }

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
