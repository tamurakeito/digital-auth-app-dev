### 概要

デジタル認証アプリのテスト環境で、下記までを実行するスクリプトです。
- トークンエンドポイントからアクセストークンを取得する
- 署名トランザクション開始エンドポイントで署名トランザクションIDを取得する
- 認可エンドポイントから、デジタル認証アプリ（web画面）へのリダイレクトURLを取得する

### 実行方法

下記を実行してください。
```
% pnpm install
% pnpm start

// 成功すると下記のようにターミナルに出力されるので、そのリンクでデジタル認証アプリのWeb画面に飛べます

// ブラウザで以下のURLにアクセスして認証を完了してください:
// https://sb-auth-and-sign.go.jp/api/realms/main/protocol/openid-connect/auth?response_type=code&client_id=.....
```

※ `.env`ファイルのセットアップが必要です<br>
※ Cloud KMSを利用して署名するため、権限のあるGoogleアカウントでの`gcloud auth login`が必要です（hestia-engineerメンバーの皆さんには付与されています）
