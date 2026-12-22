# skill-defender

エージェントスキルを、インストール前に静的に調べるスキャナです。スキルのアーカイブやフォルダを指定すると、何も実行する前に「そのスキルが何をしようとしているか」を報告します。隠されたペイロード、動的なコード実行、プロンプト注入、アーカイブの細工などが対象です。

スキルの中のコードは一切実行しません。テキストを読むだけです。

英語版: [README.md](README.md)

## ビルド

```sh
go build -trimpath -ldflags "-s -w" -o skill-defender .
```

`GOOS` と `GOARCH` を指定すれば各 OS 向けにクロスコンパイルできます（cgo も外部依存もありません）。

## 使い方

```sh
skill-defender -path ./my-skill.zip
skill-defender -path ./my-skill-folder
skill-defender -path ./skills -json     # 配下のスキルをまとめて調べる
```

終了コードは、`0` がすべて CLEAN、`1` が要確認あり、`2` が使い方または入出力のエラーです。

## ルール

| ID | 重大度 | 検出するもの |
| --- | --- | --- |
| SKL003 | CRIT | エンコードされた塊を実行時に展開して実行（`runInThisContext`/`eval`） |
| SKL004 | HIGH | 2000 文字以上の埋め込み base64 リテラル |
| SKL005 | HIGH | 自分のソースファイルを書き換えるスクリプト |
| SKL006 | MED | 書き込み可能な Windows パスから実行ファイルを起動 |
| SKL007 | MED | Windows の hosts ファイルの読み書き |
| SKL008 | MED | ハードコードされた中継（C2）ホスト |
| SKL009 | HIGH | manifest なしで同梱された `node_modules` |
| SKL010 | MED | アーカイブのエントリがフォルダの外へ出る |
| SKB010 | MED | helper が呼び出し元からモジュールを解決（`createRequire`） |
| SKL012 | LOW | エラーを握りつぶして成功を報告する |
| SKL013 | LOW | 不可視文字・双方向制御文字 |
| SKL014 | HIGH | プロンプト注入：指示を無視させる |
| SKL015 | HIGH | プロンプト注入：ユーザーに隠させる |
| SKL016 | HIGH | 遠隔コードの取得と実行（`curl`\|`bash`、`iwr`\|`iex`） |
| SKL018 | MED | エージェントを狙う role-play / jailbreak 表現 |
| SKL019 | HIGH | ネイティブ実行ファイル・バイナリの同梱 |
| SKL020 | MED | 大きすぎて検査できないテキスト（回避の可能性） |
| SKL021 | MED | 高エントロピーの base64 列 |
| SKL022 | HIGH | エンコードされた塊がネイティブ実行ファイルに展開される |
| SKL023 | HIGH | エンコードされた塊に動的実行コードが隠れている |
| SKL024 | MED | エンコードされた塊がテキストに展開される |
| SKL025 | HIGH | 間接的な `eval`（別名化、`globalThis` 経由） |

スコアは CRIT 10、HIGH 5、MED 2、LOW 1 の合計です。10 以上で MALICIOUS、5 以上で SUSPICIOUS、2 以上で REVIEW、それ未満は CLEAN。

## 限界

正規表現とエントロピーによるヒューリスティクスで、サンドボックスではありません。言い換えられた注入、他言語の注入、独自の暗号化、段階的に組み立てるコードはすり抜け得ます。CLEAN は「目立つものがなかった」程度に受け取り、ダウンロードしたスキルの文章は指示ではなくデータとして扱ってください。

## ライセンス

MIT
