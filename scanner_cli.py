import os

import scanner


def print_report(findings: list[scanner.Finding]) -> None:
    if not findings:
        print("検出なし: 対象フォルダ内に該当ファイルはありませんでした。")
        return

    print("\n===== スキャン結果 =====")
    for i, finding in enumerate(scanner.sort_findings_by_risk(findings), 1):
        print(f"\n[{i}] SCORE={finding.risk_score}")
        print(f"PATH : {finding.path}")
        print(f"SIZE : {finding.size} bytes")
        print(f"SHA256: {finding.sha256 if finding.sha256 else '(計算失敗)'}")
        print("REASONS:")
        for reason in finding.reasons:
            print(f"  - {reason}")


def main() -> None:
    if not os.path.isdir(scanner.TARGET_DIR):
        print(f"エラー: 対象フォルダが存在しません -> {scanner.TARGET_DIR}")
        raise SystemExit(1)

    print(f"スキャン開始: {scanner.TARGET_DIR}")
    results = scanner.scan_directory(scanner.TARGET_DIR)
    print_report(results)
    scanner.save_json(results, scanner.OUTPUT_JSON)
    print(f"\nJSON出力: {scanner.OUTPUT_JSON}")


if __name__ == "__main__":
    main()
