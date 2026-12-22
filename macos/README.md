# Mac での準備

ターミナルを3つ開き、いずれも ZIP を展開した `package.json` のあるフォルダに移動します。Finder でそのフォルダを右クリックし「フォルダに新規ターミナル」を使うと簡単です。管理者権限は使いません。

## 1. ターミナル A：初回の準備

```sh
node -v
npm -v
python3 --version
tailscale funnel status
```

どれかが使えない、または 443 番がすでに使われている場合は止めてください。既存の `~/.config/mcp-auth-proxy` や `~/Gemini-Share` がある場合はそのまま流用せず、以前の設定と中身を確認します。

```sh
mkdir -m 700 "$HOME/Gemini-Share"
npm ci --ignore-scripts --no-audit --no-fund
node node_modules/supergateway/dist/index.js --config macos/supergateway.json --checkConfig
```

`Gemini-Share` に動作確認用のテキストファイル `test.txt` だけを置きます。設定チェックが失敗したら先に進みません。

## 2. ターミナル A：ファイルの読み取りを開始

```sh
node node_modules/supergateway/dist/index.js --config macos/supergateway.json
```

この画面は開いたままにします。2回目以降はここから始めます。

## 3. ターミナル B：認証を開始

Tailscale の自分の端末一覧で、この Mac の完全な DNS 名を確認します。下の `your-mac.example.ts.net` だけを置き換えます。`https://` や `/mcp` は付けません。

```sh
export MCP_PUBLIC_HOST='your-mac.example.ts.net'
export MCP_SID_GRACE=0 MCP_ALLOW_MASTER_BEARER=0
export MCP_LOCKDOWN_CMD='tailscale funnel --https=443 off'
python3 -B proxy/server.py
```

## 4. ターミナル C：端末内で確認

```sh
curl -fsS http://127.0.0.1:8010/healthz
curl -fsS http://127.0.0.1:8020/healthz
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8020/mcp
```

1つ目が成功し、2つ目が `ok`、最後が `401` なら認証なしの接続は拒否されています。結果が違う場合や起動時にポートの競合があれば公開しません。

## 5. 外部接続が必要な間だけ公開

公開を望む場合のみ C で実行します。バックグラウンド常駐にはしません。

```sh
tailscale funnel --https=443 http://127.0.0.1:8020
```

表示された HTTPS のホスト名がターミナル B の指定と同じことを確認し、[Gemini の登録](../CONNECT.md) に進んでください。中止は C → B → A の順で `Control+C` です。
