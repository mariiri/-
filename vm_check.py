import subprocess


# subprocess:
# Python から OS の外部コマンドを実行するための標準モジュール。
# このファイルでは ssh コマンドを呼び出して、
# 指定した仮想マシン（VM）へ接続できるか確認する用途で使っている。


def check_vm_connection(host, user):
    # host: 接続先VMのIPアドレスやホスト名
    # user: SSH接続に使うユーザー名
    try:
        # subprocess.run(...) で外部コマンドを1回実行する。
        # 今回は:
        #   ssh user@host "echo connected"
        # を実行して、SSH接続できるかを確認している。
        result = subprocess.run(
            ["ssh", f"{user}@{host}", "echo connected"],
            # 標準出力・標準エラー出力を result に格納する
            capture_output=True,
            # 出力を bytes ではなく文字列(str)として受け取る
            text=True,
            # 10秒で応答がなければタイムアウトさせる
            timeout=10
        )

        # returncode == 0 はコマンド成功を意味する。
        # つまり SSH 接続して echo connected を実行できたので、
        # VM は到達可能と判断して True を返す。
        if result.returncode == 0:
            return True

        # 0以外は接続失敗や認証失敗などの可能性があるため False。
        return False
    except Exception:
        # 例:
        # - ssh コマンド自体が見つからない
        # - タイムアウトした
        # - 実行中に予期しないエラーが出た
        # この場合も「接続できなかった」とみなして False を返す。
        return False


if __name__ == "__main__":
    # 直接このファイルを実行したときだけ、
    # 下の簡易テストコードを動かす。
    host = "192.168.64.2"
    user = "pi"

    # VMへのSSH接続可否をチェック
    status = check_vm_connection(host, user)

    # True なら接続成功、False なら接続失敗
    print("VM alive:", status)
