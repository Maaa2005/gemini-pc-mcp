# 登録・動作確認・停止

先に [Mac](macos/README.md) または [Windows](windows/README.md) の手順を終えてください。

## Gemini に登録する

1. Gemini の設定からアプリ連携の画面を開き、外部 MCP のカスタムアプリを追加します。表示名は例として `自分のファイル`。追加項目がないアカウントでは利用できません。公開を終了してください。
2. C に表示された **自分の PC** の HTTPS URL の末尾に `/mcp` を1つだけ付けます。Mac は `https://<自分のホスト名>/mcp`、Windows は `https://<自分のホスト名>:8443/mcp`。認証は OAuth を使います。
3. 自分が開始した連携であること、承認画面のドメインが自分のホスト名と一致することを確認します。初回承認コードは次のファイルを自分の PC のテキストエディタで開いて確認し、承認画面だけに入力します。Gemini のチャット、配布者、サポート担当には渡さないでください。

   - Mac：Finder の「フォルダへ移動」で `~/.config/mcp-auth-proxy/owner_code`
   - Windows：メモ帳の「開く」で `%USERPROFILE%\.config\gemini-files\owner_code`

4. Gemini で `@自分のファイル 許可されているフォルダを確認し、その中の test.txt だけを読んでください` と依頼します。許可先が自分の `Gemini-Share` だけで、用意した内容が返れば確認完了です。

## 使い終わったら

1. C で `Ctrl+C` を押し、`tailscale funnel status` で今回の転送が消えたことを確認します。残っている場合は、自分が開始した転送に限り Mac は `tailscale funnel --https=443 off`、Windows は `tailscale funnel --https=8443 off` を実行して再確認します。
2. B、A の順で `Ctrl+C` を押します。必要がなくなった資料は共有フォルダから取り出します。停止しても Gemini 側のアプリ登録は残ります。
3. 連携を終了する場合は Gemini 側でも解除し、展開先で Mac は `python3 proxy/gemini_mcp_ctl.py revoke-all`、Windows は `py -3 proxy/gemini_mcp_ctl.py revoke-all` を実行して発行済みの認証を失効させます。

## 動かない場合

- `401`：端末内で認証なしの確認をしたときは正常です。Gemini から途中で切れるときは再接続します。認証を無効にしたり、8010 番を代わりに公開したりしないでください。
- `invalid_csrf`：承認を連打せず、古いタブを閉じて連携をやり直します。
- `locked`、見覚えのない承認要求：すぐに C → B → A を停止し、転送の停止と認証の失効を確認します。管理コマンドの `unlock` は再公開を伴うため、接続テストとしては使わないでください。
- アプリが見つからない：受け取った ZIP は、Gemini アカウント側の利用条件や組織の制限を変更するものではありません。
