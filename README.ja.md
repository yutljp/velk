<div align="center">

<img width="160" height="160" alt="velk" src="https://github.com/user-attachments/assets/31a1c0c1-3ca4-4d9f-8d88-917cc43bd49e" />

# velk

機械語を、そのままコンパイルできる C に。

[English](README.md) | 日本語

</div>

velk は、実行ファイルやオブジェクトファイルを読み、その機械語と同じ計算をする C を出力する
デコンパイラです。コマンドラインから使えるほか、JavaScript API と MCP サーバを通して LLM エージェントにも
使わせることができます。

```c
int sum_until_zero(int *p, int n) {
    int64_t i;
    int32_t v3;
    int32_t v4;

    if (n <= 0) {
        return 0;
    }
    v3 = 0;
    for (i = 0; i < (uint32_t)n; i++) {
        v4 = p[i];
        if (v4 == 0) {
            break;
        }
        v3 += (v4 <= 0 ? 0 : v4);
    }
    return v3;
}
```

## 対応する入力

| 命令セット | ELF | PE | Mach-O |
| --- | :---: | :---: | :---: |
| x86-64 | ✓ | ✓ | ✓ |
| AArch64 | ✓ | ✓ | ✓ |
| x86-32 | ✓ | ✓ | |
| ARM32 (A32/T32、リトルエンディアン) | ✓ | | |
| MIPS32 (両バイト順) | ✓ | | |
| RISC-V RV64GC (リトルエンディアン) | ✓ | | |

ヘッダーのないコードと UPX で圧縮されたファイルも読めます。[入力](docs/INPUT.ja.md)を参照してください。

## ビルド

edition 2024 に対応した stable の Rust が必要です。

```bash
git checkout v0.2.1    # 最新のリリース。開発中のブランチをビルドする場合は省略
cargo build --release --locked
```

実行ファイルは `target/release/velk` です。

## 使い方

```bash
velk --functions path/to/binary          # 関数の一覧
velk --decompile path/to/binary main     # 1 つの関数をデコンパイル
velk --decompile path/to/binary          # すべての関数をデコンパイル
velk --disasm    path/to/binary 0x1000   # 逆アセンブル
velk --xrefs     path/to/binary main     # main への参照
velk --strings   path/to/binary          # 文字列と参照元
velk --classes   path/to/binary          # C++ のクラスを JSON で
```

すべての操作とオプションは `velk --help` で確認できます。出力形式、スレッド、スクリプト、JSON サーバに
ついては[コマンドラインガイド](docs/USAGE.ja.md)で説明しています。

## エージェントから使う

`velk --mcp` は標準入出力で MCP を提供します。MCP クライアントに stdio のサーバとして、実行ファイルの
フルパスを指定して登録してください。`mcpServers` の JSON ファイルで設定するクライアントでは次のようになります。

```json
{
  "mcpServers": {
    "velk": { "command": "/path/to/velk", "args": ["--mcp"] }
  }
}
```

エージェントは `velk_read_api` で概要と例を読み、`velk_run_script` に短い JavaScript を渡して、
必要な情報だけをバイナリから取り出します。

```js
const b = velk.open("/path/to/binary");
b.functions({ named: true }).slice(0, 5).map(f => ({ addr: f.addr, name: f.name }));
```

スクリプトはコマンドラインからも `velk --run script.js` で実行できます。詳しくは
[スクリプト API](src/script/api/index.md) を参照してください。

## ドキュメント

velk の使い方

- [コマンドラインガイド](docs/USAGE.ja.md): 操作、出力形式、スレッド、スクリプト、JSON サーバ。
- [スクリプト API](src/script/api/index.md): スクリプトと MCP で使う JavaScript API(英語)。
- [入力](docs/INPUT.ja.md): ヘッダーのないコードと UPX で圧縮された実行ファイル。
- [命令アドレス](docs/INSTRUCTION_ADDRESSES.ja.md): 出力した C の行と命令の対応。
- [解析結果の保存](docs/ANALYSIS_CACHE.ja.md): `<binary>.velk-cache` ファイル。
- [プログラムの比較](docs/COMPARISON.ja.md): 2 つの版の差分と注釈のコピー。

復元する情報

- [関数シグネチャ](docs/CALLS.ja.md): 呼び出し規約、引数、呼び出し先。
- [構造体の復元](docs/STRUCTURES.ja.md): メモリアクセスからのフィールド配置。
- [ライブラリシグネチャ](docs/LIBRARY_SIGNATURES.ja.md): 静的リンクされたライブラリ関数の名前。
- [C++ のクラスと例外テーブル](docs/CPP_CLASSES.ja.md)
- [Windows COM](docs/WINDOWS_COM.ja.md): インターフェースのメソッド呼び出しと GUID の名前。
- [Go のバイナリ](docs/GO.ja.md): 型記述子とインターフェーステーブル。
- [文字列の自動復元](docs/STRING_DECODING.ja.md): 実行時に組み立てる、または復号する文字列。
- [API ハッシュ](docs/API_HASHES.ja.md): 名前のハッシュで解決するインポート。
- [指標の抽出](docs/IOCS.ja.md): URL、ドメイン、アドレス、パス、レジストリキー。

簡略化

- [制御フローの簡略化](docs/CONTROL_FLOW.ja.md): 定数になる条件とディスパッチループ。
- [式の簡略化](docs/MBA.ja.md): ビット演算と算術演算が混ざった式。

検索と実行

- [メモリの検索と読み出し](docs/MEMORY.ja.md): バイト列の検索、型付きの読み出し、標準の定数。
- [関数の類似度](docs/SIMILARITY.ja.md)
- [読み込んだコードの実行](docs/EMULATION.ja.md): エミュレーションとアンパック。
- [シンボリック実行](docs/SYMBOLIC.ja.md): アドレスに到達する入力の探索。

開発

- [アーキテクチャ](docs/ARCHITECTURE.ja.md)
- [テスト](docs/TESTING.ja.md)
- [SMT による検査](docs/SMT_RULES.ja.md)
- [変更履歴](CHANGELOG.md)(英語)

## ライセンス

MIT。[LICENSE](LICENSE) を参照してください。
