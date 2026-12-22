# Windows での準備

展開した `package.json` のあるフォルダーをエクスプローラーで開き、アドレス欄に `powershell` と入力して Enter を押します。同じ場所で計3つ開き、A、B、C として使います。管理者権限や実行ポリシーの変更は不要です。

## 1. PowerShell A：初回の準備

```powershell
node -v
npm.cmd -v
py -3 --version
tailscale funnel status
```

どれかが使えない、または 8443 番がすでに使われている場合は止めてください。`py` がなく `python --version` で Python 3 が確認できた場合は、以下の `py -3` を `python` に置き換えます。ユーザーフォルダーに `.config\gemini-files` や `Gemini-Share` がすでにあれば、中身を確認するまで流用しません。

```powershell
New-Item -ItemType Directory -Path "$HOME\Gemini-Share"
npm.cmd ci --ignore-scripts --no-audit --no-fund
node node_modules/supergateway/dist/index.js --config windows/supergateway.json --checkConfig
```

`Gemini-Share` に動作確認用の `test.txt` だけを置きます。設定チェックが失敗したら先に進みません。

## 2. PowerShell A：ファイルの読み取りを開始

```powershell
node node_modules/supergateway/dist/index.js --config windows/supergateway.json
```

この画面は開いたままにします。2回目以降はここから始めます。

## 3. PowerShell B：認証を開始

Tailscale の自分の端末一覧で、この PC の完全な DNS 名を確認します。下の `your-pc.example.ts.net` だけを置き換え、`:8443` は残します。

```powershell
$env:MCP_PUBLIC_HOST = 'your-pc.example.ts.net:8443'
$env:MCP_SID_GRACE = '0'
$env:MCP_ALLOW_MASTER_BEARER = '0'
$env:MCP_LOCKDOWN_CMD = 'tailscale funnel --https=8443 off'
py -3 -B proxy/server.py
```

## 4. PowerShell C：端末内で確認

```powershell
curl.exe -fsS http://127.0.0.1:8010/healthz
curl.exe -fsS http://127.0.0.1:8020/healthz
curl.exe -sS -o NUL -w '%{http_code}\n' http://127.0.0.1:8020/mcp
```

1つ目が成功し、2つ目が `ok`、最後が `401` であることを確認します。結果が違う場合や起動時にポートの競合があれば公開しません。

## 5. 外部接続が必要な間だけ公開

公開を望む場合のみ C で実行します。タスク登録や自動再公開は行いません。

```powershell
tailscale funnel --https=8443 http://127.0.0.1:8020
```

表示された HTTPS のホスト名とポートが B の指定と同じことを確認し、[Gemini の登録](../CONNECT.md) に進んでください。中止は C → B → A の順で `Ctrl+C` です。
