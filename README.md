# AWS ドリル

AWS 認定試験（CLF-C02・SAA-C03・SAP-C03）対策の演習 Web アプリです。オリジナル問題 708 問（各試験 236 問）を、解説・構成図・苦手の復習・模擬試験・動画で解説で学べます。

- 公開ページ: https://ukaseru-rub.github.io/aws-drill/
- サーバー不要の静的ファイルだけで動きます。学習記録はブラウザ（localStorage）に保存されます。
- ホーム画面に追加すると、オフラインでも動きます。

## ファイル
- `index.html` アプリ本体
- `questions.js` 問題データ（`window.BANK = { saa, clf, sap }`）
- `manifest.webmanifest`・`sw.js`・`icons/` PWA 用
- `tools/validate.mjs` 問題データの検証（`node tools/validate.mjs`）

## 注意
このアプリは個人が作った非公式の学習アプリで、Amazon Web Services（AWS）とは関係ありません。AWS、AWS Certified などは Amazon.com, Inc. またはその関連会社の商標です。問題は AI を使って作ったオリジナルで、実際の試験問題ではなく、誤りが含まれる可能性があります。誤りは Issues で教えてください。
