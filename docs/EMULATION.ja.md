# 読み込んだコードの実行

[English](EMULATION.md) | 日本語

`velk --emulate BIN FUNCTION --emulation-options JSON`、JavaScript の `b.emulate()`、MCP の
`velk_emulate` は、関数のリフトした命令を IR のインタープリターで実行します。`--unpack` は、
パックされた Linux ELF や Windows PE をエントリーポイントから実行し、復元したイメージを解析します。
対応するのは x86-64、AArch64、x86-32、リトルエンディアンの ARM32（A32 と T32）です。
コードがホストで実行されることはなく、毎回新しいイメージから始め、
ファイルもキャッシュした解析結果も変更しません。

## 関数の実行

各バイトを鍵と XOR するルーチン `decode(unsigned char *buffer, unsigned count, unsigned key)` では、
エンコードしたバッファーをヒープに置き、そのアドレスを第 1 引数に渡します。ここではヒープが
`0x10000000` から始まると仮定しています。
イメージがその範囲を使う場合は[初期状態](#初期状態)を参照してください。

```sh
velk --emulate app.elf decode --emulation-options '{"arguments":["0x10000000",6,93],"memory":[{"address":"0x10000000","bytes":[53,56,49,49,50,93]}],"reads":[{"address":"0x10000000"}],"stepLimit":100000,"timeLimitMs":1000}'
```

CLI は短いテキストの結果を、`--json` を付けると結果全体を出力します。`memory`
は実行で変わった連続した領域を、`address`、最終的な `bytes`、`hex` のダンプで並べます。この例では
`68 65 6c 6c 6f 00`（"hello"）です。初期の書き込みが基準になるため、実行による変更だけが現れます。

JavaScript も同じオプションを取ります。アドレスと 2^53 - 1 を超える値は文字列で指定します。

```js
const b = velk.open("app.elf");
const r = b.emulate("decode", {
  arguments: ["0x10000000", 6, 93],
  memory: [{address: "0x10000000", bytes: [53, 56, 49, 49, 50, 93]}],
  reads: [{address: "0x10000000"}],
  trace: true
});
if (r.reason !== "return") throw new Error(r.error ?? r.reason);
r.reads[0].value;
```

`b.getFunction("decode").emulate(options)` は選んだ関数を実行し、`b.emulate()`
は命令アドレスも受け付けます。`end: ["0x401020", "0x401040"]` はどちらかのアドレスの実行前に止めます。
終了アドレスは命令の境界でなければならず、
関数が見つかっていない範囲では最も大きい終了アドレスがリフトの範囲を区切ります。
関数の途中から始めるには、それまでの命令が用意するはずのレジスターとメモリーが必要です。

MCP の `velk_emulate` は `{path, start, options, arch?}` を取り、JSON の結果をテキストで返します。
フィールドの選択や大きなダンプの切り出しには `velk_run_script` を使います。`velk_read_api` に
`topic: "emulation"` を渡すと、すべてのオプションと結果のフィールドの説明が得られます。`--serve`
も同じオプションを受け付けます。

## 結果

| フィールド | 意味 |
| --- | --- |
| `reason`, `error`, `address`, `steps` | 止まった理由と場所、それまでのステップ数。 |
| `returnValue`, `registers` | 整数の戻り値と最終的なレジスター。 |
| `memory`, `reads` | 変わった領域と、指定した読み出しの結果。 |
| `stdout`, `stderr`, `files` | 取り込んだ出力と、確定した仮想ファイル。 |
| `heapBase`, `heapSize`, `stackPointer` | ヒープの位置とスタックポインターの初期値。 |
| `trace` | `trace: true` のときの、通った命令アドレス。 |
| `antiAnalysis`, `apiCalls` | 扱った解析妨害の検査と、Windows API の呼び出し。 |

停止理由は `return`、`exit`、`end address`、`trap`、`stack check failed`、`step limit`、`time limit`、
`error` です。CLI が成功するのは `return` と `end address` だけで、MCP
はほかの停止をエラーにしますが結果は返します。不正な設定は入力エラーになります。

## 初期状態

- `registers` は、`rax`、x86-32 の `eax`、`x0`、`sp`、`r0`
  などの完全な名前に符号なしの値を対応させます。`al` のような部分的な名前は拒否し、
  ベクターレジスターはインタープリターの 64 ビットの半分の名前を使います。
  レジスターはスタックポインターを除いて 0 から始まり、x86 の方向フラグはクリアされています。
- `arguments` は、スタック上のものも含め、
マシンワードの整数やポインターを復元した呼び出し規約で渡し、`registers` より優先します。
浮動小数点の値、集成体、複数ワードの引数、Go の引数には、
レジスターやメモリーの明示的な設定が必要です。
- `memory` の要素は、`bytes`、または `value` と `width`（1、2、4、8、
リトルエンディアン）を持ちます。マップされた書き込み可能なメモリーが必要で、合計 16 MiB までです。
最後に適用するため、スタック上の引数のバイトも置き換えられます。
こうして与えたヒープのバイトは確保より前に置かれます。
- セクションはアドレスと書き込み保護を保ちます。ファイル上のデータがないセクションは 0 として読め、
  実行可能なセクションは変更できません。
- 書き込み可能なスタックは初期のスタックポインターの周囲 1 MiB です。16 MiB のヒープは、`0x10000000`
  からの範囲が空いていればそこに、なければ別の空き範囲に置きます。どちらも 0 で始まります。
  入力を用意する前に `heapBase` を知るには、`end` でエントリーのアドレスに止めます。
  スタックと重なるイメージや、ヒープの範囲がないイメージは拒否します。ストリームのオブジェクトと
  argv は、`malloc` が動く前にヒープの領域を確保します。

ELF と Mach-O の実行では専用の 4 KiB のスレッドローカル領域を用意し、x86-64 の FS ベース、i386 の GS
ベース、AArch64 の `tpidr_el0` がそこを指します。`tlsBase` でベースを変更でき、
重なる範囲やあふれる範囲は拒否します。スタックガード `0x6a09e667bb67ae00`（i386 では下位 32 ビット、
`canary` で変更可）は、FS + `0x28`、GS + `0x14`、そのオフセットを使う AArch64
のシステムレジスター方式のビルドでは TP + `0x28` に置きます。AArch64 の glibc
はグローバルなガードを使い、定義された `__stack_chk_guard` も設定します。TLS のほかのバイトは x86
の自己ポインターを除いて 0 で、TLS のローダーではありません。
明示したレジスターとメモリーの入力が優先します。`__stack_chk_fail` や `__stack_chk_fail_local`
の呼び出しは `stack check failed` で止まります。Windows PE には
[モデル化したプロセス](#windows-のプロセス)を用意し、
それ以外のイメージにランタイムのローダーはありません。

## 入力と出力

```sh
velk --emulate app.elf check_flag --emulation-options '{"stdin":{"text":"flag{input}\n"}}'
velk --emulate app.elf main --emulation-options '{"argv":["app","candidate"]}'
velk --emulate app.elf decode_buffer --emulation-options '{"reads":[{"symbol":"decoded"}]}'
```

`stdin` には、`text`（UTF-8）、`hex`（空白を挟めるバイトの組）、
`file`（実行前に読むホストのファイル）のどれか 1 つを、16 MiB まで指定します。
入力がなければファイルの終わりです。`stdinDescriptors` はほかの記述子もそこに結び付けます。`argv`
はプログラム名を含み、`argc` と null で終わるポインターの配列を用意します。`arguments`
とは併用できず、Go の関数にも使えません。

入力関数は、記述子 0 への `read`、`fread`、`fgets`、`gets`、`getchar`、`scanf`、`fscanf`、`sscanf`
で、`v` で始まる名前と `__isoc99_` の名前も含みます。スキャンは `d i u x X o`、`s`、`c`、幅、
代入の抑止に対応し、ほかの変換は指定子をエラーに示して止まります。インポートまたは定義された `stdin`、
`stdout`、`stderr` には標準の `FILE` ポインターを用意し、
ほかのストリームには[ファイル](#ファイルストリーム)が必要です。`puts`、`putchar`、`fputs`、`fwrite`、
記述子 1 と 2 への `write` は `stdout` と `stderr` に追記します。これらは不正なシーケンスを置換した
UTF-8 で、それぞれ 16 MiB までです。

`printf`、`fprintf`、`sprintf`、`snprintf` は、`%d %i %u %x %X %o %c %s %p %%`、長さ
`hh h l ll j z t`、フラグ `- + # 0`、`*` を含む幅と精度に対応します。文字列の精度はバイト数で、`%p`
は `0x` 付きの 16 進、0 は `(nil)` です。`sprintf` は終端の NUL を書き、`snprintf`
は全体の長さを返して容量より 1 少ないバイト数まで書きます。ワイド文字、浮動小数点の変換、
位置指定の引数、`%n` はエラーで止まります。`v` で始まる printf と scanf の関数は対象の `va_list`
を受け付けます。AArch64 の Mach-O で可変長引数の入出力を直接呼ぶと、
引数の配置が未実装のため止まります。

`socket`、`connect`、`bind`、`listen`、`accept`、`send`、`recv`、`close` はメモリー上の相手を使い、
ホストのソケットは開きません。`socketPeer` は `stdin` と同じ形式で、すべてのソケットが共有する、
`recv` が返すバイトを与えます。送信は成功し、`close` は記述子を解放します。

C++ のストリームのモデルは、64 ビットの ELF と Mach-O にある、マングルされた libstdc++ と libc++
のインポートを認識します。`std::cout` への C 文字列、`std::string`、文字、10 進整数、`endl`、`flush`
を取り込み、`std::cin` から単語、行、10 進整数を読みます。文字列の格納は libstdc++
の小さな文字列とヒープ上の文字列、libc++ の短い文字列と長い文字列に対応し、Mach-O では libc++
の代替の文字列レイアウトを使います。文字列の生成と破棄、`std::ios_base::Init`、`__cxa_atexit`
による登録を、通常のメモリー、出力、ヒープの上限の中でモデル化しています（シンボリックな文字列は
4,096 から 65,536 バイト）。書式の変更、入力の失敗、整数のオーバーフロー、認識できない C++
の呼び出しは診断とともに止まります。独自のロケールと一般的な文字列の操作はモデル化しておらず、
確保の容量はモデルが選んだものです。

Linux ELF の `read`、`write`、`exit`、`exit_group` のシステムコールは、x86-64（`syscall`）、
i386（`int 0x80`）、AArch64（`svc 0`）で同じストリームのモデルを使います。
不明な番号は診断とともに止まり、ほかのファイル操作とシステムコールはモデル化していません。

## 実行後のメモリーの読み出し

`reads` は、エラーや上限で止まった後も含め、実行後のメモリーを読みます。各要素では、`address`、
定義されたデータの `symbol`、ポインターを持つ `register` の完全な名前のどれか 1 つと、バイト数
`length`（省くと NUL まで）を指定します。`format` は `string`（既定）、`bytes`、`hex`、`integers` で、
整数には長さを割り切る 1、2、4、8 の `width` が必要です。値は符号なしのリトルエンディアンの 10
進文字列です。各結果は `address`、正確な `bytes`、書式を整えた `value` を持ちます。
マップされていないメモリー、未定義のレジスター、存在しないシンボル、
終端のない文字列はエラーの結果になります。読み出しは合計 16 MiB までで、ステップ数の上限とは独立です。

## ライブラリの呼び出し

内部の呼び出しはリフトしたコードを実行し、ライブラリの呼び出しは次のモデルを使います。

- `memcpy`、`memmove`、`memset`、`memchr`、`memrchr`、`strlen`、`strnlen`、`strcmp`、`strncmp`、
  `strcasecmp`、`strncasecmp`、`strchr`、`strrchr`、`strstr`、`memcmp`、`strcpy`、`strncpy`、
  `strdup`、`strndup` はマップと権限を確認します。重なる `memcpy` は拒否し、比較は libc
と符号が一致するバイトの差を返します。
- `atoi`、`atol`、`strtol`、`strtoll`、`strtoul`、`strtoull` は基数 0 から 36 に対応し、
  求められれば終端ポインターを書き、オーバーフローのときだけ `errno` を `ERANGE` にします。PE と
  COFF では
`long` は 32 ビットです。
- `malloc`、`calloc`、`realloc`、`free` はアラインされたヒープの領域を使います。使い切ると 0
を返し、`realloc` は小さいほうのサイズをコピーし、`free` は確認するだけで領域を再利用しません。
- `qsort` と `bsearch` は比較関数をエミュレートしたコードとして呼びます。
- `sleep`、`usleep`、`nanosleep` は時計を進めます。`getrlimit` は `RLIM_INFINITY` から始まり、
  `setrlimit` が実行ごとに更新します。`setlocale` は `C` と `POSIX` を受け付けます。

インポートのスロットへの書き込みは、その呼び出しの行き先を変えます。ほかのインポートの呼び出しは、
`callReturns` か `skipCalls` で扱わない限りエラーで止まります。`callReturns: {"external_name": 7}`、
またはアドレスをキーにした指定は、モデルより優先する結果を与え、モデルの効果は省きます。
`skipCalls: true` は扱えない呼び出しに 0 を返し、モデルはそのまま動きます。Windows では、
インポートしていないライブラリの `LoadLibraryA/W`、一覧にない名前の `GetProcAddress`、
イメージのセクションへの `VirtualProtect` も可能にします。どちらも整数の結果だけを与えます。
規約上そのような呼び出しが上書きしてよいレジスターは、定義された結果を除いて `"unknown"`
になります（`free` のような void の呼び出しでは結果も不明です）。
部分的な書き込みは既知のビットを保ち、不明なビットを使うと止まるため、
後の可変長引数関数のプロローグがそれを保存すると止まることがあります。

## ファイルストリーム

オプションの `files: {"input": [79, 75, 10], "output": []}` は、CLI、JavaScript、`velk_emulate`
で仮想パスを使えるようにします。パスは完全一致で、出力も含め開くパスすべてに項目が必要です。
ホストのファイルは読みません。

```sh
velk --emulate app.elf read_file --emulation-options '{"files":{"input":[79,75,10]}}' --json
```

`fopen`、`fclose`、`fread`、`fwrite`、`fgets`、`fputs`、`fflush`、`setvbuf`、`fileno`、`feof`、
`ferror` は、UTF-8 のパスに対してモード `r`、`w`、`a`、`r+`、`rb`、`wb`、`ab`、`r+b`、`rb+`
に対応します。どのモードも改行の変換をせずバイトをそのまま保ちます。`w` は切り詰め、`a` は末尾に書き、
`r+` は 1 つの位置で読み書きします。末尾を越えて読むとファイル終端の指示子が立ち、
ちょうど達しただけでは立ちません。向きの違う転送はエラー指示子を立てて失敗し、サイズ 0 の転送は 0
を返します。`fread` は完全な要素の数を返し、最後の不完全な要素も消費します。`fgets` は改行を残して
NUL を加え、サイズ 1 では NUL だけを書きます。成功した `fputs` は 0 を返します。`setvbuf`
はモードを記録するだけで、`setbuf` は null のバッファーだけを受け付けます。

`fflush(file)`、`fflush(NULL)`、`fclose` は内容を結果の `files` に確定します。
外側の関数から戻ってもファイルは閉じません。保留中の書き込みはほかのストリームから見えますが、
確定するまで結果には現れません。ホストには書き込まず、内容は合計 16 MiB までです。Linux ELF の
`open` は読み取り専用のファイルに対応し、`O_CLOEXEC` と `O_LARGEFILE` も指定できます。`read` と
`close` はその記述子を受け付け、記述子は 3 から始まり再利用しません。ほかのフラグ、記述子への
`write`、書式付きの入出力、シーク、指示子のクリア、仮想ファイルへの `getline` には対応していません。
不明なパス、対応していないモード、不正または閉じた `FILE *` は、それを示す診断とともに止まります。

## 時刻、乱数、解析妨害

`rand` と `srand` は、実行ごとに、シード 1 から始まる glibc の既定の数列に従います。`time` は固定の
Unix 時刻（0 または `time` オプション）を返し、null でない引数にも対象のポインター幅で書き込みます。
`signal` は Linux のハンドラーを記録して以前のものを返し、`alarm`
は保留中のタイマーを置き換えてその時間を返します。x86-64 の ELF では、`int3` は `SIGTRAP`
のハンドラーを呼び、ブレークポイントの後から再開します。`exit`
は仮想ファイルをフラッシュして止まります。終了ハンドラーを登録する関数の呼び出しは診断とともに止まり、
`_exit` はモデル化していません。

`antiAnalysis` には `debuggerPresent`、`ptraceTracemeSucceeds`、`parentProcessId`、`tracerProcessId`、
`dumpable`、`preload`、`clockTicksPerInstruction` を設定します。たとえば
`{"antiAnalysis":{"debuggerPresent":true,"parentProcessId":42,"preload":"/lib/example.so"}}` です。
既定では、`ptrace(PTRACE_TRACEME)` は 1 回だけ成功し、`getppid` は 1 を返し、
`prctl(PR_SET_DUMPABLE)` は成功し、`getenv("LD_PRELOAD")` は未設定で、`/proc/self/status` と
`/proc/self/maps` は仮想の内容を返し、デバッガーの API は false を返します。`rdtsc`、`rdtscp`、
`cntvct_el0`、`clock_gettime`、`gettimeofday`、`GetTickCount`、`QueryPerformanceCounter` は、
実行した命令ごとに `clockTicksPerInstruction`（既定値 1）ずつ進みます。結果の `antiAnalysis`
は扱った検査を並べます。シンボリック実行も、同じ親プロセス ID、デバッガーの応答、ダンプ可能かどうか、
最初の `PTRACE_TRACEME` の結果を使います。

## 上限とエラー

`stepLimit` の既定値は、100000 個の IR 文に、バイトごとの処理を含むモデルの作業量を加えたものです。
`timeLimitMs` の既定値は 1000 ミリ秒で、実行中とリフトの後に確認するため、
厳密な打ち切りではありません。リフトするコード範囲は 64 KiB まで、呼び出しの深さは 128 まで、
モデルの 1 回のメモリー操作は 16 MiB までです。`trace` では、
繰り返しの文字列命令が同じアドレスを繰り返すことがあります。マップされていないメモリーの読み出し、
保護されたメモリーへの書き込み、使えないフラグ、対応していない命令やシステムコール、
外部の機械の状態を必要とする操作は、命令とアクセスしたアドレスを示して明示的に止まり、
不足した値や呼び出しの結果を推測することはありません。
自動の文字列の復元は標準入力を与えず入出力のモデルも実行しないため、
入力に依存するデコーダーには明示的なエミュレーションが必要です。

## Windows のプロセス

x86-64 と i386 の PE はモデル化したプロセスで実行します。オプションは CLI、JavaScript、MCP、
`--serve` で共通です。

### プロセスの準備

8 KiB の TEB が `tlsBase` にあり、x86-64 では GS、i386 では FS から参照します。PEB には、
イメージのベース、プロセスのパラメーター、メインモジュール、ntdll、kernel32、kernelbase、
インポートした DLL を載せたローダーの一覧が入ります。モデル化した DLL は読み取り専用の PE
ヘッダーとエクスポートディレクトリーを持ちます。名前付きの IAT の項目、エクスポートの走査、
`GetProcAddress`（名前またはモデル化した序数）、`GetModuleHandleA/W`、`LoadLibraryA/W`
は同じアドレスを使い、ホストの DLL は開きません。不明な API は、`callReturns` か `skipCalls`
で扱わない限り DLL 名で修飾した名前を示して止まります。メインモジュールのエクスポートの転送、
序数だけのインポート、DLL の初期化ルーチンには対応していません。`apiCalls` は DLL 名で修飾した名前と
16 進のスカラー引数を順に並べます。可変長引数の CRT 関数は固定の引数だけ、
シグネチャが不明な関数は引数なしです。

### プロセスのパラメーター

`windows: {commandLine, imagePath, environment}` の既定値は `program.exe`、`C:\\program.exe`、
空の環境です。文字列は UTF-16 で、ANSI のモジュール名と `GetCommandLineA` には ASCII が必要です。
環境変数の名前は大文字と小文字を区別せず、重複と埋め込まれた NUL は拒否します。`GetCommandLineA/W`、
`GetEnvironmentStringsW`、`FreeEnvironmentStringsW` がこれらを返します。
プロセスのメタデータはプログラムの確保より前にヒープを使うため、明示的なヒープのバッファーは初期の
`memory` の書き込みで確保します。`sh tests/scripts/make_windows_emulation_fixtures.sh`
でビルドしたフィクスチャの例です。

```sh
velk --emulate target/windows-emulation-fixtures/x86_64.O0.exe process_parameters --emulation-options '{"windows":{"commandLine":"program.exe sample","environment":{"NAME":"value"}}}' --json
```

### スレッドローカルストレージ、スレッド、終了

静的な TLS のテンプレートと 0 で埋める領域を用意してから、選んだ関数の前に TLS コールバックを
`DLL_PROCESS_ATTACH` で 1 回動かします。その書き込みは結果に現れます。`TlsAlloc`、`TlsFree`、
`TlsGetValue`、`TlsSetValue` は 64 個の TEB のスロットをモデル化します。

`CreateThread` は、null のセキュリティ記述子、既定のスタックサイズ、0 のフラグに対応します。
実行は逐次的で、保留中のスレッドは `WaitForSingleObject` が `INFINITE` で待つと動き、タイムアウト 0
では保留中と報告します。各スレッドは独自のスタック、TEB、最後のエラー、静的な TLS、
動的なスロットを持ちます。コールバックは開始ルーチンの前に `DLL_THREAD_ATTACH` を、ルーチンが戻るか
`ExitThread` を呼んだ後に `DLL_THREAD_DETACH` を、null の予約引数で受け取ります。`GetExitCodeThread`
は完了まで `STILL_ACTIVE` を返します。有限や入れ子の待機、保留中のスレッドのハンドルを閉じること、
最初のスレッドでの `ExitThread` は診断とともに止まります。

`ExitProcess` は TLS コールバックを `DLL_PROCESS_DETACH` と null でない予約引数で動かしてから、
終了ステータスを記録します。モデル化した CRT が読み込まれていれば、
先にそのストリームをフラッシュして閉じます。その後の CRT の stdio は何も書かず、CRT
が持つ標準ハンドルは閉じられますが、ほかのファイルハンドルは使えます。デタッチ中の呼び出しは、
失敗した書き込みも含めて `apiCalls` に残ります。`exit` はまず `atexit` と `_onexit`
のハンドラーを逆順に呼びますが、`ExitProcess` を直接呼ぶと呼びません。
始まっていないスレッドはコールバックを受け取らず、デタッチのコールバック内の `ExitProcess`
は止まります。選んだ関数から普通に戻ってもプロセスは終了しません。

### 時刻、プロセス ID、デバッガーの検査

`GetCurrentProcessId` と `GetCurrentThreadId` は 1000 と 1001 を返し、疑似ハンドル、`ExitProcess`、
TEB の最後のエラーをモデル化しています。`Sleep` は待たずに時計を進め、`Sleep(INFINITE)` は止まります。
`GetTickCount`、`GetTickCount64`、`QueryPerformanceCounter/Frequency`、`GetSystemTimeAsFileTime` は
1 GHz の命令の時計を共有し、`time` は FILETIME の起点を決めます。PEB の `BeingDebugged` と
`CheckRemoteDebuggerPresent` は `antiAnalysis.debuggerPresent`（既定値 false）を使い、
`IsDebuggerPresent` はプログラムによる書き込みも含めて現在の PEB のバイトを読み、`NtGlobalFlag` は 0
です。PEB のデバッガー関連の読み出しと、デバッガーや時刻の API の呼び出しは `antiAnalysis`
に現れます。

### C ランタイム

インポートした msvcrt と ucrt の関数は、C ライブラリのモデルを同じ上限で使います。メモリー、文字列、
確保の関数、整数の書式付き出力とスキャン、ファイルストリームです。`__acrt_iob_func` は UCRT
の標準ストリームを与えます。UCRT の書式付き出力は `__stdio_common_vfprintf` と
`__stdio_common_vsprintf`、スキャンは長さの制限がない NUL 終端の入力で `__stdio_common_vsscanf`
を使い、既定のロケールを必要とし、対応していないオプションのビットを拒否します。
文字列への書式付き出力は、切り詰めない出力には従来の終端のオプションを、切り詰めには標準の
`snprintf` のオプションを受け付けます。`_crt_atexit` は終了時のコールバックを登録します。`printf`、
`sprintf`、`sscanf`、`atexit` のようなインラインのラッパーは UCRT のエクスポート表になく、
インポートすると準備の段階で失敗します。CRT のファイルストリームにはバイナリモードが必要で、
テキストの変換、`realloc`、CRT の起動処理、即時終了の関数には対応していません。

### ヒープと仮想メモリー

`GetProcessHeap` は PEB のヒープのハンドルを返します。`HeapAlloc`、`HeapReAlloc`、`HeapFree`
はサイズ 0 も含めてブロックのサイズを管理します。再確保は残るバイトを保ち、`HEAP_ZERO_MEMORY`
は増えたバイトを 0 にし、`HEAP_REALLOC_IN_PLACE_ONLY` は移動を拒み、
失敗すると元のブロックと最後のエラーを保ちます。領域は 16 MiB のヒープから取り、再利用しません。
不正なハンドル、ブロックのポインター、対応していないフラグは止まり、ヒープの例外には対応していません。
[HeapReAlloc](https://learn.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heaprealloc)を参照してください。

`VirtualAlloc` は `MEM_RESERVE`、`MEM_COMMIT`、その両方に対応し、4 KiB のページ、64 KiB
の予約のアラインメント、別枠の合計 16 MiB を使います。`VirtualFree`
は元のアドレスでのコミットの解除と予約全体の解放に対応し、ほかのアドレスでは止まります。
再コミットしたページは 0 です。`VirtualProtect` は 1 つの予約内のコミット済みのページを変更し、
最初のページの以前の保護を返します。以前の保護を受け取るポインターが null なら呼び出しは失敗し、
ほかの不正な出力ポインターは API の境界で止まります。`PAGE_NOACCESS`、`PAGE_READONLY`、
`PAGE_READWRITE` とその実行可能な版では読み書きの権限を強制します。仮想メモリーの実行、
イメージやヒープの保護の変更、変更範囲内の出力ポインター、ガードページ、ほかのフラグは、
成功を報告せずに止まります。
[VirtualAlloc](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc)を参照してください。

### 文字列

`lstrlenA/W` は対になっていないサロゲートも含めてバイト数か UTF-16 の単位数を数え、null には 0
を返します。`MultiByteToWideChar` と `WideCharToMultiByte` は UTF-8（65001）と、CP_ACP（0）または
1252 での ASCII に対応し、ほかのコードページと ASCII でない ANSI は止まります。
長さを明示すると埋め込まれた NUL を保ち、-1 は終端を含み、容量 0 はサイズを問い合わせます。
不正なフラグやパラメーター、容量の不足、厳密な Unicode の失敗は最後のエラーを設定し、
それ以外では不正な UTF-8 や UTF-16 は U+FFFD になります。
[MultiByteToWideChar](https://learn.microsoft.com/en-us/windows/win32/api/stringapiset/nf-stringapiset-multibytetowidechar)と
[WideCharToMultiByte](https://learn.microsoft.com/en-us/windows/win32/api/stringapiset/nf-stringapiset-widechartomultibyte)を参照してください。

### ファイルとコンソール

`GetStdHandle` とプロセスのパラメーターは仮想の標準ハンドルを公開します。`WriteFile`、`ReadFile`、
`CreateFileA/W`、`CloseHandle` は `files` への同期的なアクセスを与え、ハンドルを閉じた後は CRT
のストリームと共有します。両方を同時に開くと止まります。読み出しはファイルの終わりで短い数を返し、
ハンドルごとの位置を進めます。書き込みはすぐ結果に現れます。作成の方法 1 から 5、
汎用の読み書きのアクセス、読み書きの共有をモデル化しています。パスは ASCII で、
大文字と小文字を区別せず、2 種類のスラッシュを同じものとして扱います。ホストへのアクセス、
カレントディレクトリー、ディレクトリーのモデル、セキュリティ記述子、非同期の入出力、シークはなく、
対応していないアクセス、属性、共有のフラグ、相対的なパスの要素は止まります。
読み書きの呼び出しには数を受け取るポインターが必要です。`WriteConsoleA/W` は、
コンソールとして振る舞う仮想の出力ハンドルへの ASCII か正しい UTF-16 を取り込みます（W の数は UTF-16
の単位）。Wine との比較ではリダイレクトした出力に `WriteFile` を使います。
[CreateFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea)を参照してください。

### レジストリ

`windows.registry` で内容を与えます。たとえば
`{"HKEY_CURRENT_USER\\Software\\Example":{"Count":{"type":4,"bytes":[37,0,0,0]}}}` です。
`HKEY_CLASSES_ROOT`、`HKEY_CURRENT_USER`、`HKEY_LOCAL_MACHINE`、`HKEY_USERS`、`HKEY_CURRENT_CONFIG`
の 5 つのルートと、与えたキーの親はすべて存在します。名前は ASCII で大文字と小文字を区別しません。
型は `REG_*` の番号、データは生のバイト（文字列は UTF-16LE）です。`RegOpenKeyExA/W`、
`RegQueryValueExA/W`、`RegCloseKey` は既定のビューで読み取ります。問い合わせは型とサイズを報告し、
短いバッファーには `ERROR_MORE_DATA` を返し、最後のエラーは変えません。ANSI の文字列の問い合わせには
ASCII が必要です。書き込み、列挙、別のビュー、`RegGetValue` には対応していません。
[RegQueryValueEx](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryvalueexa)を参照してください。
フィクスチャの `documented_registry` は与えた DWORD を返します。

```sh
velk --emulate target/windows-emulation-fixtures/x86_64.registry.O0.exe documented_registry --emulation-options '{"windows":{"registry":{"HKEY_CURRENT_USER\\Software\\Example":{"Count":{"type":4,"bytes":[37,0,0,0]}}}}}' --json
```

### 例外

アクセス違反、整数の 0 による除算、`int3` は、i386 の `fs:[0]` か x64 の `.pdata`
のハンドラーに渡します。ハンドラーは探索を続けるか、`CONTEXT` の整数レジスター、XMM レジスター、
命令ポインターを変えて再開できます。連鎖と巻き戻しの探索は 128 フレームまでです。
戻りアドレスは継続する命令で探し、そこが認識した x64 のエピローグの始まりならハンドラーを飛ばします。
x64 の巻き戻しは、バージョン 1 のスタック確保、保存した整数レジスター、
フレームポインターに対応します。連鎖した巻き戻しの記録、プロローグやエピローグ内の例外、
繰り返しの命令、スケールしない大きな確保、遠い保存レジスターのオフセット、XMM の保存、マシンフレーム、
入れ子の例外、言語固有のハンドラー、ほかの処理結果は診断とともに止まり、フラグ、セグメントセレクター、
デバッグレジスター、x87 の状態など、モデル化していないコンテキストのフィールドの読み書きも止まります。
仮想的な `ContextRecord` は公開しません。API のモデルに渡された不正なポインターは API
の境界で止まります。未定義のコンテキストのビットは、ハンドラーが変えた後も未定義のままです。

## Linux ELF と Windows PE のアンパック

```sh
velk --unpack -D packed.elf main
velk --unpack --iocs packed.elf
velk --unpack --strings packed.elf
velk --unpack --save-unpacked recovered.elf --sections packed.elf
velk --unpack --unpack-at 0x401200 -D packed.elf main
```

アンパックは x86-64、i386、AArch64 の Linux ELF と、x86-64 と i386 の Windows PE に対応します。
実行中に書き込まれたアドレスか、マップされた `--unpack-at` のアドレスを実行する前に止まります。
結果には、エントリー、停止アドレス、ステップ数、理由、マップされた領域、書き込まれた領域、
実行された領域が入り、書き込まれたコードか指定したアドレスに達すれば `newEntry` が設定されます。
達しなければ `no unpacking observed` を報告します。CLI はこれを標準エラー出力に出し、
`--save-unpacked` は入力と同じ形式で再構築したイメージを新しいパスに書き出します。JavaScript、MCP、
`--serve` では `b.unpacking` として取得でき、上限は `unpack` オプションで渡します。

```js
const b = velk.open("packed.elf", {
  cache: false,
  unpack: {stepLimit: 1000000, memoryLimit: 67108864, timeLimitMs: 5000}
});
JSON.stringify(b.unpacking, null, 2);
```

`stopAddress` は省略できます。既定値は IR 文 1,000,000 個、
書き込まれた異なるバイトと保存するマップ済みのバイトに 64 MiB、5,000 ミリ秒で、最大値は 10,000,000、
256 MiB、60,000 です。

再構築した ELF は、入力のロード領域にエミュレーションの書き込みを反映し、
書き込まれたヒープのページを実行可能なロード領域として加えますが、スタックと TLS
のデータは含めません。イメージへの書き込みは許し、`mprotect` はホストの保護に触れずにモデル化します。

PE は呼び出しを飛ばす設定でモデル化したプロセスで実行します。`LoadLibraryA/W`
はどのライブラリにもモデル化したイメージを与え、`GetProcAddress`
はどの名前にもそこでの固有のアドレスを与え、イメージのセクションへの `VirtualProtect`
は成功して以前の保護を報告します。
モデル化したライブラリはプロトタイプが分かるすべての関数を一覧に載せ、モデルのない関数は 0
を返すため、エクスポート名のハッシュによるインポートの検索も働きます。再構築した PE は、
ヘッダーとセクションを最終的なメモリーの内容で保ち、停止アドレスをエントリーポイントにします。
モデル化した関数のアドレスを持つワードは実行中に解決したインポートで、1
つのライブラリについて連続するものは、入力のインポートとともに専用の `.idata`
セクションに置くインポート表の 1 項目になります。これにより、
復元したコードはインポートを名前で呼びます。
ヘッダーにそのセクションの余地がなければワードはそのままです。
最後のセクションの後のデータは再構築したセクションの後に続け、
そこを指していた署名のディレクトリーは消去します。

`VirtualAlloc` のメモリーにコピーしたコードは到達時のメモリーから実行し、
イメージ内で書き込まれたアドレスに最初に達したところで止まります。確保した領域は出力に含めません。PE
ヘッダーで始まる確保領域の書き込まれたコードに制御が達した場合（マップした内部のプログラム）、
出力はそのプログラムだけで、マップされたアドレスをベースにし、インポートは 1 回ずつ載せます。
それ以外の形で元のエントリーポイントが確保したメモリーに残る場合は復元できず、
別の上限まで実行してアンパックなしと報告します。

## テスト

`cargo test --release --test emulation -- --test-threads 3` は、
`tests/scripts/make_emulation_fixtures.sh` で C のフィクスチャを、自動ベクトル化なしの `-O0` と
`-O2` で、x86-64、AArch64、x86-32、ARM32、Thumb の ELF としてビルドします。
戻り値とバッファーをコンパイルした C と比較し、結果全体をライブラリ、CLI、JavaScript の 2 つの入口、
MCP の間で比較します。macOS では arm64 と x86-64 の参照用の実行ファイルもエミュレートします。
この文書の CLI と JavaScript の例も実行します。Windows ARM64 のフィクスチャは、プロセスの準備が
x86-64 と i386 に限られるため、明示したインポート先を通して 64 ビットのポインターと 32 ビットの
`long` での出力とスキャンを確認します。

Windows のテストは両方のアーキテクチャーを `-O0` と `-O2` でコンパイルし、プロセスの状態、
エクスポートの呼び出し、ヒープの内容、仮想メモリーの状態遷移、拒否されたアクセスを確認し、
インターフェース間で結果を比較します。ページのアラインメントには SMT
による確認と具体的なオーバーフローの例があります。`windows_matches_wine` は、プロセス、メモリー、
文字列、ファイル、レジストリ、CRT のフィクスチャの stdout、stderr、終了コード、ファイルのバイトを、
メモリーのチェックサムと変換の結果も含め、CRLF を正規化して Wine と比較します。`target/`
の下にプレフィックスとランタイムのディレクトリーを用意し、Wine
が起動できなければ理由を示してネイティブとの比較を飛ばします。クラッシュ時のデバッガーは無効にし、
Wine の各呼び出しには 45 秒のタイムアウトとファイルへの出力の取り込みを設け、
違いをすべて集めてから失敗します。共通のフィクスチャが Wine
に渡さない場合は個別のエミュレーションのテストで確認します。レジストリを開くオプションのビット `1`
（[RegOpenKeyEx](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regopenkeyexa)は
0 か `REG_OPTION_OPEN_LINK` を受け付けます）、
レジストリでないハンドルを閉じること（[RegCloseKey](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regclosekey)には開いたキーが必要です）、
与えた終端のないデータの問い合わせ（[RegSetValueExW](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regsetvalueexw)は終端を数に含めることを求めます）です。
Wine が Windows より寛容な変換のパラメーターの検査は飛ばします。隣に `.exe.stdout` と `.exe.status`
がある保存済みの実行ファイルを比較するには
`uv run tools/compare_windows_reference.py target/wine-reference` を実行します。stdout
と終了ステータスの違いをすべて報告し、個別の 3
つの場合を含むレジストリの取り込みでは共通の場合だけを比較します。
