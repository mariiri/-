import os
import sys
from dataclasses import asdict
from typing import List

from PySide6.QtCore import QThread, Signal
from PySide6.QtGui import QAction, QFont
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QStatusBar,
    QStyleFactory,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

import scanner


# ワーカー（重い処理を別で実行する担当クラス）
# QThread（UIを止めずに並行実行する仕組み）を継承する
class ScanWorker(QThread):
    # シグナル（イベント通知）: 進捗をUIへ送る
    # 値: processed(処理済み), total(総数), current_path(現在ファイル), stage(工程)
    progress_update = Signal(int, int, str, str)

    # シグナル（イベント通知）: スキャン完了をUIへ送る
    # 値: findings(結果一覧), error_message(エラーメッセージ)
    finished_scan = Signal(object, str)

    def __init__(self, target_dir: str) -> None:
        super().__init__()
        self.target_dir = target_dir

    def run(self) -> None:
        # コールバック（後で呼ばれる関数）を定義し、
        # scanner.scan_directory 側の進捗をUIへ中継する
        def on_progress(processed: int, total: int, current_path: str, stage: str) -> None:
            self.progress_update.emit(processed, total, current_path, stage)

        try:
            # バックエンド（画面を持たない処理本体）を実行
            findings = scanner.scan_directory(self.target_dir, progress_callback=on_progress)

            # 結果を危険度順にソート（並び替え）
            findings_sorted = scanner.sort_findings_by_risk(findings)

            # 正常終了を通知
            self.finished_scan.emit(findings_sorted, "")
        except Exception as exc:  # pragma: no cover
            # 例外（エラー）時は文字列にして通知
            self.finished_scan.emit([], str(exc))


# メインウィンドウ（アプリ画面全体）
class ScannerMainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Simple Malware Scanner")
        self.resize(1180, 760)

        # 状態（state）を保持
        self.findings: List[scanner.Finding] = []
        self.worker: ScanWorker | None = None

        # 入力UI
        self.path_edit = QLineEdit(scanner.TARGET_DIR)
        self.path_edit.setPlaceholderText("スキャン対象フォルダを入力")
        self.browse_button = QPushButton("参照...")
        self.scan_button = QPushButton("スキャン開始")
        self.save_button = QPushButton("JSON保存")
        self.save_button.setEnabled(False)

        # サマリー表示（要約表示）
        self.summary_label = QLabel("検出件数: 0")
        self.stage_label = QLabel("処理工程: 待機中")

        # 進捗バー（progress bar）
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(0)
        self.progress_bar.setFormat("%v / %m")

        # 結果一覧テーブル
        self.results_table = QTableWidget(0, 6)
        self.results_table.setHorizontalHeaderLabels(
            ["SCORE", "ファイル名", "パス", "サイズ(bytes)", "SHA256", "理由数"]
        )
        self.results_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.results_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.results_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.results_table.verticalHeader().setVisible(False)
        self.results_table.horizontalHeader().setStretchLastSection(False)
        self.results_table.setColumnWidth(0, 80)
        self.results_table.setColumnWidth(1, 220)
        self.results_table.setColumnWidth(2, 430)
        self.results_table.setColumnWidth(3, 110)
        self.results_table.setColumnWidth(4, 300)
        self.results_table.setColumnWidth(5, 80)

        # 詳細表示エリア（選択中1件を表示）
        self.detail_view = QPlainTextEdit()
        self.detail_view.setReadOnly(True)
        self.detail_view.setPlaceholderText("ここに選択した結果の詳細が表示されます。")

        # 画面構築（レイアウト作成）
        self._build_ui()
        self._build_menu()
        self._connect_signals()

        # ステータスバー（画面下の状態表示）
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("準備完了")

    def _build_ui(self) -> None:
        # レイアウト（部品の配置）を作る
        central = QWidget()
        self.setCentralWidget(central)

        root = QVBoxLayout(central)
        root.setSpacing(10)

        # 上段: 対象フォルダ入力
        target_group = QGroupBox("対象フォルダ")
        target_layout = QHBoxLayout(target_group)
        target_layout.addWidget(QLabel("フォルダ:"))
        target_layout.addWidget(self.path_edit, 1)
        target_layout.addWidget(self.browse_button)
        root.addWidget(target_group)

        # 中段: 操作ボタンと進捗
        control_group = QGroupBox("操作")
        control_layout = QHBoxLayout(control_group)
        control_layout.addWidget(self.scan_button)
        control_layout.addWidget(self.save_button)
        control_layout.addSpacing(10)
        control_layout.addWidget(self.summary_label)
        control_layout.addSpacing(20)
        control_layout.addWidget(self.stage_label, 1)
        control_layout.addWidget(self.progress_bar, 1)
        root.addWidget(control_group)

        # 下段: 結果一覧 + 詳細
        result_group = QGroupBox("検出結果")
        result_layout = QVBoxLayout(result_group)
        result_layout.addWidget(self.results_table, 7)
        result_layout.addWidget(QLabel("詳細"), 0)
        result_layout.addWidget(self.detail_view, 3)
        root.addWidget(result_group, 1)

    def _build_menu(self) -> None:
        # メニュー（画面上部の項目）を定義
        file_menu = self.menuBar().addMenu("ファイル")

        browse_action = QAction("対象フォルダを開く...", self)
        save_action = QAction("結果をJSON保存...", self)
        exit_action = QAction("終了", self)

        # triggered（クリック発生時イベント）に処理を接続
        browse_action.triggered.connect(self.select_target_dir)
        save_action.triggered.connect(self.save_results)
        exit_action.triggered.connect(self.close)

        file_menu.addAction(browse_action)
        file_menu.addAction(save_action)
        file_menu.addSeparator()
        file_menu.addAction(exit_action)

    def _connect_signals(self) -> None:
        # シグナル接続（部品の操作と関数を結びつける）
        self.browse_button.clicked.connect(self.select_target_dir)
        self.scan_button.clicked.connect(self.start_scan)
        self.save_button.clicked.connect(self.save_results)
        self.results_table.itemSelectionChanged.connect(self.show_selected_detail)

    def select_target_dir(self) -> None:
        # ダイアログ（選択ウィンドウ）で対象フォルダを選ぶ
        current_dir = self.path_edit.text().strip() or os.path.expanduser("~")
        selected = QFileDialog.getExistingDirectory(self, "対象フォルダを選択", current_dir)
        if selected:
            self.path_edit.setText(selected)

    def start_scan(self) -> None:
        # 入力チェック（不正入力の早期リターン）
        target_dir = self.path_edit.text().strip()
        if not target_dir:
            QMessageBox.warning(self, "入力エラー", "対象フォルダを入力してください。")
            return
        if not os.path.isdir(target_dir):
            QMessageBox.critical(self, "フォルダエラー", f"対象フォルダが存在しません:\n{target_dir}")
            return

        # すでにスキャン中なら二重起動を防止
        if self.worker is not None and self.worker.isRunning():
            return

        # スキャン前にUIを初期化
        self._set_busy(True)
        self._reset_progress_for_start()
        self.status_bar.showMessage(f"スキャン中: {target_dir}")
        self.detail_view.clear()
        self.results_table.setRowCount(0)
        self.findings = []

        # ワーカー起動（重い処理を別スレッドで実行）
        self.worker = ScanWorker(target_dir)
        self.worker.progress_update.connect(self.on_progress_update)
        self.worker.finished_scan.connect(self.on_scan_finished)
        self.worker.start()

    def on_progress_update(self, processed: int, total: int, current_path: str, stage: str) -> None:
        # stage（工程名）ごとに表示を切り替える
        if stage == "collecting":
            # 収集中は総件数が未確定なので不定表示
            self.stage_label.setText("処理工程: ファイル一覧を収集中")
            self.progress_bar.setRange(0, 0)
            return

        if stage == "scanning":
            # 走査中は processed / total で進捗を更新
            maximum = total if total > 0 else 1
            self.progress_bar.setRange(0, maximum)
            self.progress_bar.setValue(min(processed, maximum))

            if current_path:
                # 現在ファイル名を表示（basename: パスの最後の名前）
                name = os.path.basename(current_path)
                self.stage_label.setText(f"処理工程: スキャン中 ({name})")
            else:
                self.stage_label.setText("処理工程: スキャン中")
            return

        if stage == "done":
            # 完了時はバーを最大値へ合わせる
            maximum = total if total > 0 else 1
            self.progress_bar.setRange(0, maximum)
            self.progress_bar.setValue(maximum)
            self.stage_label.setText("処理工程: スキャン完了")

    def on_scan_finished(self, findings: object, error_message: str) -> None:
        # まずUIロック解除
        self._set_busy(False)

        if error_message:
            # エラー通知して終了
            self.stage_label.setText("処理工程: エラー")
            QMessageBox.critical(self, "スキャンエラー", error_message)
            self.status_bar.showMessage("スキャン失敗")
            return

        # 正常終了: 結果をテーブルへ反映
        self.findings = findings if isinstance(findings, list) else []
        self.populate_table()

        count = len(self.findings)
        self.summary_label.setText(f"検出件数: {count}")
        self.save_button.setEnabled(count > 0)
        self.status_bar.showMessage(f"スキャン完了: {count} 件検出")

    def populate_table(self) -> None:
        # テーブルを結果で埋め直す
        self.results_table.setRowCount(len(self.findings))
        for row, finding in enumerate(self.findings):
            filename = os.path.basename(finding.path)
            values = [
                str(finding.risk_score),
                filename,
                finding.path,
                str(finding.size),
                finding.sha256 if finding.sha256 else "(計算失敗)",
                str(len(finding.reasons)),
            ]
            for col, value in enumerate(values):
                self.results_table.setItem(row, col, QTableWidgetItem(value))

        if self.findings:
            # 1行目を選択して詳細をすぐ見られるようにする
            self.results_table.selectRow(0)

    def show_selected_detail(self) -> None:
        # 選択中の行番号を取得
        selected = self.results_table.selectionModel().selectedRows()
        if not selected:
            self.detail_view.clear()
            return

        row = selected[0].row()
        if row < 0 or row >= len(self.findings):
            return

        # 1件分の詳細文字列を組み立てる
        finding = self.findings[row]
        lines = [
            f"SCORE : {finding.risk_score}",
            f"PATH  : {finding.path}",
            f"SIZE  : {finding.size} bytes",
            f"SHA256: {finding.sha256 if finding.sha256 else '(計算失敗)'}",
            "",
            "REASONS:",
        ]
        for reason in finding.reasons:
            lines.append(f"  - {reason}")

        lines.append("")
        lines.append("RAW(JSON):")
        lines.append(str(asdict(finding)))
        self.detail_view.setPlainText("\n".join(lines))

    def save_results(self) -> None:
        # 保存対象がない場合は終了
        if not self.findings:
            QMessageBox.information(self, "保存", "保存できる結果がありません。")
            return

        # 保存先をユーザーに選んでもらう
        target_dir = self.path_edit.text().strip() or scanner.TARGET_DIR
        default_path = os.path.join(target_dir, "scan_results.json")
        out_path, _ = QFileDialog.getSaveFileName(
            self,
            "スキャン結果を保存",
            default_path,
            "JSON Files (*.json);;All Files (*.*)",
        )
        if not out_path:
            return

        try:
            # バックエンドAPI（機能呼び出し口）でJSON保存
            scanner.save_json(self.findings, out_path, target_dir=target_dir)
        except Exception as exc:
            QMessageBox.critical(self, "保存エラー", str(exc))
            return

        self.status_bar.showMessage(f"保存完了: {out_path}")
        QMessageBox.information(self, "保存完了", f"結果を保存しました。\n{out_path}")

    def _reset_progress_for_start(self) -> None:
        # スキャン開始前の進捗表示へ戻す
        self.stage_label.setText("処理工程: 開始準備")
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(0)

    def _set_busy(self, busy: bool) -> None:
        # busy=True の間は入力をロック（操作不可）にする
        self.scan_button.setEnabled(not busy)
        self.browse_button.setEnabled(not busy)
        self.path_edit.setEnabled(not busy)

        if busy:
            self.save_button.setEnabled(False)
            self.summary_label.setText("検出件数: スキャン中...")


def main() -> None:
    # QApplication（Qtアプリ本体）を作成
    app = QApplication(sys.argv)

    # Windows風スタイルを優先して適用
    available_styles = {s.lower() for s in QStyleFactory.keys()}
    if "windowsvista" in available_styles:
        app.setStyle("WindowsVista")
    elif "windows" in available_styles:
        app.setStyle("Windows")

    # 全体フォント設定
    app.setFont(QFont("Segoe UI", 10))

    # メイン画面を表示してイベントループ（待受ループ）開始
    window = ScannerMainWindow()
    window.show()
    sys.exit(app.exec())


# このファイルを直接実行したときだけ main() を呼ぶ
if __name__ == "__main__":
    main()
