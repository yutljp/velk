# コマンドラインガイド

[English](USAGE.md) | 日本語

コマンドは、操作を 1 つ、入力ファイル、操作の引数の順に書きます:
`velk <OPERATION> [OPTIONS] INPUT [FUNCTION]`。関数は名前か仮想アドレスで指定します。
`velk --help` ですべてのオプションを表示します。

## 操作

| 操作 | 結果 |
| --- | --- |
| `-f`, `--functions` | 見つけた関数 |
| `-s`, `--sections` | セクション |
| `-D`, `--decompile` | 指定した関数の疑似 C。指定がなければすべての関数 |
| `-d`, `--disasm` | 1 つの関数の逆アセンブル |
| `-i`, `--ir` | 1 つの関数の最適化後の IR |
| `-c`, `--card` | 関数カード(JSON) |
| `--summary` | 関数の短い要約(JSON) |
| `--xrefs`, `--callers`, `--callees`, `--path` | 参照とコールグラフの問い合わせ(JSON) |
| `--strings`, `--constants` | 文字列と命令の即値、およびその参照元(JSON) |
| `--search`, `--read-memory`, `--detect-constants` | [メモリの検索と読み出し](MEMORY.ja.md) |
| `--classes` | [C++ のクラス](CPP_CLASSES.ja.md)(JSON) |
| `--iocs` | [指標](IOCS.ja.md) |
| `--similar` | [類似した関数](SIMILARITY.ja.md) |
| `--compare` | [2 つ目のバイナリとの比較](COMPARISON.ja.md) |
| `--emulate` | 関数またはアドレスの[実行](EMULATION.ja.md) |
| `--explore`, `--solve`, `--opaque` | [シンボリック実行](SYMBOLIC.ja.md) |
| `-I`, `--identify`, `-b`, `--build-signatures` | [ライブラリシグネチャ](LIBRARY_SIGNATURES.ja.md) |
| `--annotate`, `--annotation`, `--annotations`, `--unannotate`, `--export-project`, `--import-project`, `--origins` | 永続的な注釈 |
| `-r`, `--run` | JavaScript ファイルをスクリプト API に対して実行 |
| `-m`, `--mcp` | 標準入出力でスクリプト API を MCP として提供 |
| `--serve` | スクリプト API を改行区切りの JSON で提供 |
| `--api-docs` | API のトピックの一覧、または 1 つのトピックの表示 |

## 出力

逆アセンブルのコメントには、認識した文字列リテラル、関数とインポートの呼び出し先、データシンボル、
復号した文字列の名前を出します。`velk --disasm --json` は `addr`、`instruction`、`comment` を持つ
命令のレコードを出力します。スクリプトの `f.disasm()` も同じレコードを返します。

`-D --addresses` は文に命令アドレスを付け、`-D --json` は疑似 C と行からアドレスへの対応表を
出力します。[命令アドレス](INSTRUCTION_ADDRESSES.ja.md)を参照してください。

## スレッド

バイナリ全体の処理には使える CPU コアを使います。`VELK_THREADS=1` で 1 つのワーカーで実行し、
ほかの正の整数でワーカー数を制限します。結果は関数の順に並びます。

## 入力の選択

Mach-O のユニバーサルファイルは、実行中のマシンに合うスライスを開きます。ほかのスライスは
`--arch x86_64`(または `arm64`、`arm64e`)で選びます。Linux では、ローダーはファイルを読み取り専用で
マップしたスナップショットを使い、マップできない場合はファイルを読み込みます。

ヘッダーのないコードとパックされた実行ファイルは[入力](INPUT.ja.md)を参照してください。

## 解析結果の保存と注釈

バイナリを開くと、解析結果を `<binary>.velk-cache` に保存します。保存先は `--cache PATH` または
`VELK_CACHE` で変更し、`--cache off`(`VELK_CACHE=off`)で無効にします。
[解析結果の保存](ANALYSIS_CACHE.ja.md)を参照してください。

`--annotate` で付けた名前、型、コメントはプロジェクトファイルに保存します。既定は
`<binary>.velk.json` で、`--project PATH` でほかのファイルを指定します。注釈の対象は
`velk --api-docs` の `binary` トピックに記載しています。

## スクリプトと JSON サーバ

`velk --run script.js` は JavaScript ファイルを[スクリプト API](../src/script/api/index.md) に対して実行します。

`velk --serve` は改行区切りの JSON のリクエストを読みます。リクエストは `id`、`code` と、省略可能な
`timeout_ms` を持ちます。応答は同じ `id` と、JSON の `result` か、`message` と `stack` を持つ `error` と、
`log` の配列を持ちます。結果は切り詰めません。JavaScript のグローバル変数、開いたバイナリ、
シンボリック状態はプロセスが終わるまで残るため、不要になったシンボリック状態は破棄してください。
ログにはそのリクエストの出力だけが入り、エラーやタイムアウトでセッションは終わりません。

```sh
printf '%s\n' '{"id":1,"code":"console.log(\"hello\"); ({answer:42})"}' | velk --serve
```

`velk --api-docs` は組み込みの API のトピックを一覧し、`velk --api-docs emulation` は 1 つを表示します。
