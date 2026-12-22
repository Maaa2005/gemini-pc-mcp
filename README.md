# Gemini から自分の PC のファイルを読む

Mac・Windows 用の MCP 設定キットです。自分の PC に `Gemini-Share` というフォルダを作り、Gemini に読ませたいファイルの**コピーだけ**を置きます。配布者の PC やアカウントには接続しません。

**この配布版は読み取り専用です。** ファイルの一覧・検索・読み取りができます。書き込み・削除・アプリの起動・コマンド実行のツールは提供しません。PC の画面を遠隔操作するものではありません。

## 始める前に

- 必要なもの：自分の Gemini で外部 MCP のカスタムアプリを追加できること、自分の Tailscale で Funnel が許可されていること。利用できない場合はここで止めます。配布者にアカウントや承認コードを送る必要はありません。
- PC に [Node.js](https://nodejs.org/)（24 LTS 系を想定）、[Python 3](https://www.python.org/downloads/)（3.12 推奨）、[Tailscale](https://tailscale.com/download) とその CLI が必要です。会社・学校の PC では管理者の許可を得てください。
- **Funnel はインターネットに接続口を公開します。** 同じ PC のほかの利用者やアプリからは、認証の手前にあるローカルのファイル用サービスに接続できる場合があります。共用 PC では使わないでください。読み取った内容は Gemini に渡ります。秘密・個人情報・リンク・他人のファイルは置かないでください。

## 使い方

1. ZIP を展開し、`README.md` と `package.json` があるフォルダを開きます。ここは `Gemini-Share` の外に置いてください。
2. **[Mac の手順](macos/README.md)** または **[Windows の手順](windows/README.md)** に進みます。端末内の確認が終わるまで公開しません。
3. [Gemini での登録・動作確認・停止](CONNECT.md) に進みます。自動起動や自動再公開は設定しません。

> 配布する人へ：渡すのは未使用の `gemini-pc-mcp-kit-v1.0.0.zip` だけです。自分で設定したフォルダ、認証ファイル、接続 URL、元の Git リポジトリは渡さないでください。受け取る人に GitHub アカウントは不要です。

## 構成と出典

Gemini → Tailscale Funnel（HTTPS）→ 認証プロキシ `127.0.0.1:8020` → [supergateway](https://github.com/supercorp-ai/supergateway) `127.0.0.1:8010` → [Filesystem MCP](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem)。公開するのは認証付きの 8020 だけです。`--read-only` と `--confine-roots` を有効にし、各リクエストに認証を求めます。発行する権限も `mcp:read` のみです。書き込み権限が表示されたら承認せず、接続先を確認してください。

認証部分は [kuraneko1/gemini-desktop-commander-mcp](https://github.com/kuraneko1/gemini-desktop-commander-mcp/tree/c47a6a8496ab16252b587a8db16ce51964c2d896) を基にした変更版です。[MIT ライセンス](LICENSE)。依存パッケージのバージョンは `package-lock.json` で固定しています。Google 公式の配布物ではありません。
