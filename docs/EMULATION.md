# Running loaded code

English | [日本語](EMULATION.ja.md)

`velk --emulate BIN FUNCTION --emulation-options JSON`, `b.emulate()` in JavaScript and
`velk_emulate` in MCP run a function's lifted instructions through the IR interpreter.
`--unpack` runs a packed Linux ELF or Windows PE file from its entry point and analyzes the
recovered image. Emulation supports x86-64, AArch64, x86-32 and little-endian ARM32 (A32
and T32). The code never executes on the host, and every run starts from a fresh image
without editing the file or the cached analysis.

## Running a function

For a routine `decode(unsigned char *buffer, unsigned count, unsigned key)` that XORs each
byte with the key, place an encoded buffer in the heap and pass its address as the first
argument. This assumes the heap starts at `0x10000000`; see [initial state](#initial-state)
if the image occupies that range.

```sh
velk --emulate app.elf decode --emulation-options '{"arguments":["0x10000000",6,93],"memory":[{"address":"0x10000000","bytes":[53,56,49,49,50,93]}],"reads":[{"address":"0x10000000"}],"stepLimit":100000,"timeLimitMs":1000}'
```

The CLI prints a short text report; `--json` prints the complete report. Its `memory` lists
the contiguous regions execution changed, each with `address`, final `bytes` and a `hex`
dump; here `68 65 6c 6c 6f 00` ("hello"). Initial writes are the baseline, so only changes
made by execution appear.

JavaScript takes the same options. Use strings for addresses and for values above 2^53 - 1:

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

`b.getFunction("decode").emulate(options)` runs a selected function, and `b.emulate()` also
accepts an instruction address. `end: ["0x401020", "0x401040"]` stops before either address
executes; end addresses must be instruction boundaries, and without a discovered function
the largest one bounds lifting. Starting mid-function requires the registers and memory the
preceding instructions would have set.

MCP's `velk_emulate` takes `{path, start, options, arch?}` and returns the JSON report as
text; use `velk_run_script` to select fields or slice large dumps. `velk_read_api` with
`topic: "emulation"` describes every option and result field. `--serve` accepts the same
options.

## Report

| Field | Meaning |
| --- | --- |
| `reason`, `error`, `address`, `steps` | Why and where execution stopped, after how many steps. |
| `returnValue`, `registers` | Integer return value and final registers. |
| `memory`, `reads` | Changed regions and requested reads. |
| `stdout`, `stderr`, `files` | Captured output and committed virtual files. |
| `heapBase`, `heapSize`, `stackPointer` | Heap placement and initial stack pointer. |
| `trace` | Visited instruction addresses, with `trace: true`. |
| `antiAnalysis`, `apiCalls` | Handled anti-analysis checks and Windows API calls. |

Stop reasons are `return`, `exit`, `end address`, `trap`, `stack check failed`,
`step limit`, `time limit` and `error`. The CLI succeeds only for `return` and
`end address`; MCP marks other stops as errors but keeps the report. Invalid setup is an
input error.

## Initial state

- `registers` maps full names such as `rax`, `eax` on x86-32, `x0`, `sp` or `r0` to
  unsigned values; partial names such as `al` are rejected, and vector registers use the
  interpreter's 64-bit half names. Registers start at zero except the stack pointer, and
  the x86 direction flag is clear.
- `arguments` passes machine-word integers or pointers in the recovered calling convention,
  including stack arguments, and overrides `registers`. Floating values, aggregates,
  multiword arguments and Go arguments need explicit register or memory setup.
- `memory` entries hold `bytes`, or `value` and `width` (1, 2, 4 or 8, little endian). They
  need mapped writable memory, total at most 16 MiB, and are applied last, so they can
  replace stack argument bytes. Heap bytes supplied this way precede allocations.
- Sections keep their addresses and write protection; sections without file data read as
  zero, and executable sections cannot be modified.
- The writable stack is 1 MiB around the initial stack pointer. The 16 MiB heap starts at
  `0x10000000` when that range is free, or in another free range. Both start zeroed. To learn
  `heapBase` before preparing inputs, stop at the entry address with `end`. Images that
  overlap the stack or leave no heap range are rejected. Stream objects and argv reserve
  heap space before `malloc` runs.

ELF and Mach-O runs get a separate 4 KiB thread-local mapping, pointed to by the x86-64 FS
base, the i386 GS base and AArch64 `tpidr_el0`; `tlsBase` overrides its base, rejecting
overlapping or overflowing ranges. The stack guard `0x6a09e667bb67ae00` (low 32 bits on
i386), overridden by `canary`, sits at FS + `0x28`, GS + `0x14`, and TP + `0x28` for AArch64
sysreg builds using that offset. AArch64 glibc uses the global guard, and defined
`__stack_chk_guard` symbols are set too. Other TLS bytes are zero except x86 self pointers;
this is not a TLS loader. Explicit register and memory inputs take precedence. Calls to
`__stack_chk_fail` or `__stack_chk_fail_local` stop with `stack check failed`. Windows PE
files get a [modeled process](#windows-processes); other images get no runtime loader.

## Input and output

```sh
velk --emulate app.elf check_flag --emulation-options '{"stdin":{"text":"flag{input}\n"}}'
velk --emulate app.elf main --emulation-options '{"argv":["app","candidate"]}'
velk --emulate app.elf decode_buffer --emulation-options '{"reads":[{"symbol":"decoded"}]}'
```

`stdin` takes exactly one of `text` (UTF-8), `hex` (byte pairs, whitespace allowed) or
`file` (a host file read before execution), up to 16 MiB; missing input means EOF.
`stdinDescriptors` binds further descriptors to it. `argv` includes the program name and
prepares `argc` and a null-terminated pointer array; it cannot be combined with `arguments`
or used for Go functions.

Input functions are `read` on descriptor 0, `fread`, `fgets`, `gets`, `getchar`, `scanf`,
`fscanf` and `sscanf`, including `v`-prefixed and `__isoc99_` names. Scanning supports
`d i u x X o`, `s`, `c`, widths and assignment suppression; other conversions stop with the
specifier in the error. Imported or defined `stdin`, `stdout` and `stderr` get standard
`FILE` pointers; other streams need [files](#file-streams). `puts`, `putchar`, `fputs`,
`fwrite`, and `write` on descriptors 1 and 2 append to `stdout` and `stderr`, decoded as
UTF-8 with replacement and limited to 16 MiB each.

`printf`, `fprintf`, `sprintf` and `snprintf` support `%d %i %u %x %X %o %c %s %p %%`,
lengths `hh h l ll j z t`, flags `- + # 0`, and widths and precision including `*`. String
precision counts bytes; `%p` prints `0x` hexadecimal, or `(nil)` for zero. `sprintf` writes
a terminating NUL; `snprintf` returns the full length and writes at most capacity minus one
bytes. Wide characters, floating conversions, positional arguments and `%n` stop with an
error. The `v`-prefixed printf and scanf functions accept target `va_list` objects. Direct
variadic I/O on AArch64 Mach-O stops because its argument placement is not implemented.

`socket`, `connect`, `bind`, `listen`, `accept`, `send`, `recv` and `close` use an
in-memory peer, never host sockets. `socketPeer` takes the forms of `stdin` and supplies
what `recv` returns, shared by every socket; sends succeed and `close` frees the descriptor.

C++ stream models recognize mangled libstdc++ and libc++ imports in 64-bit ELF and Mach-O.
They capture C strings, `std::string`, characters, decimal integers, `endl` and `flush` on
`std::cout`, and read words, lines and decimal integers from `std::cin`. String storage
covers libstdc++ small and heap strings and libc++ short and long strings, with libc++'s
alternate string layout on Mach-O. String construction and destruction,
`std::ios_base::Init` and `__cxa_atexit` registration are modeled, within the usual memory,
output and heap bounds (symbolic strings: 4,096 to 65,536 bytes). Formatting changes, input
failure, integer overflow and unrecognized C++ calls stop with a diagnostic; custom locales
and general string operations are not modeled, and allocation capacities are model choices.

Linux ELF `read`, `write`, `exit` and `exit_group` system calls use the same stream models
on x86-64 (`syscall`), i386 (`int 0x80`) and AArch64 (`svc 0`). Unknown syscall numbers stop
with a diagnostic; other file operations and system calls are not modeled.

## Reading memory after the run

`reads` reads memory after execution, including after an error or limit. Each entry names
exactly one of `address`, a defined data `symbol`, or a full `register` name holding the
pointer, plus a byte `length` or none to read up to a NUL. `format` is `string` (default),
`bytes`, `hex` or `integers`; integers need `width` 1, 2, 4 or 8 dividing the length and are
unsigned little-endian decimal strings. Each result has `address`, exact `bytes` and the
formatted `value`. Unmapped memory, undefined registers, missing symbols and unterminated
strings produce an error report. Reads total at most 16 MiB, independent of the step limit.

## Library calls

Internal calls run lifted code. Library calls use these models:

- `memcpy`, `memmove`, `memset`, `memchr`, `memrchr`, `strlen`, `strnlen`, `strcmp`,
  `strncmp`, `strcasecmp`, `strncasecmp`, `strchr`, `strrchr`, `strstr`, `memcmp`,
  `strcpy`, `strncpy`, `strdup` and `strndup` check mapping and permissions; overlapping
  `memcpy` is rejected, and comparisons return a byte difference with libc's sign.
- `atoi`, `atol`, `strtol`, `strtoll`, `strtoul` and `strtoull` support bases 0 to 36, write
  the end pointer when asked and set `errno` to `ERANGE` on overflow only. `long` is 32 bits
  on PE and COFF.
- `malloc`, `calloc`, `realloc` and `free` use aligned heap space; exhaustion returns zero,
  `realloc` copies the smaller size, and `free` validates without reusing space.
- `qsort` and `bsearch` call their comparator in emulated code.
- `sleep`, `usleep` and `nanosleep` advance the clock; `getrlimit` starts at
  `RLIM_INFINITY` and `setrlimit` updates it per run; `setlocale` accepts `C` and `POSIX`.

A write to an import slot redirects its calls. Other imported calls stop with an error
unless `callReturns` or `skipCalls` handles them. `callReturns: {"external_name": 7}`, or an
address key, supplies a result that overrides a model and skips its effects. `skipCalls:
true` returns zero for unhandled calls while models still run; on Windows it also lets
`LoadLibraryA/W` load an unimported library, `GetProcAddress` resolve an unlisted name, and
`VirtualProtect` change an image section. Both supply only the integer result. Registers
the convention lets such a call overwrite become `"unknown"`, except a defined result (a
void call such as `free` leaves it unknown). Partial writes keep known bits; using unknown
bits stops the run, so a later variadic prologue that spills them can stop.

## File streams

`files: {"input": [79, 75, 10], "output": []}` in the options makes virtual paths available
through the CLI, JavaScript or `velk_emulate`. Paths match exactly, and every opened path,
outputs included, needs an entry; no host file is read.

```sh
velk --emulate app.elf read_file --emulation-options '{"files":{"input":[79,75,10]}}' --json
```

`fopen`, `fclose`, `fread`, `fwrite`, `fgets`, `fputs`, `fflush`, `setvbuf`, `fileno`, `feof`
and `ferror` support modes `r`, `w`, `a`, `r+`, `rb`, `wb`, `ab`, `r+b` and `rb+` on UTF-8
paths. All modes keep bytes exactly, without newline translation. `w` truncates, `a` writes
at the end, `r+` reads and writes at one position. Reading past the end sets EOF; reaching
it exactly does not. Wrong-direction transfers set the error indicator and fail;
zero-size transfers return zero. `fread` returns complete elements and consumes a partial
last one. `fgets` keeps the newline and adds NUL, and with size one writes only NUL. A
successful `fputs` returns zero. `setvbuf` only records the mode, and `setbuf` accepts only a
null buffer.

`fflush(file)`, `fflush(NULL)` and `fclose` commit contents to the report's `files`; an
outer return does not close files. Pending writes are visible to other streams but not in
the report until committed. Nothing is written on the host; contents total at most 16 MiB.
Linux ELF `open` supports read-only files, optionally with `O_CLOEXEC` and `O_LARGEFILE`,
and `read` and `close` accept its descriptors, which start at three and are not reused.
Other flags, descriptor `write`, formatted I/O, seeking, clearing indicators, and `getline`
on virtual files are unsupported. Unknown paths, unsupported modes and invalid or closed
`FILE *` values stop with a diagnostic naming them.

## Time, randomness and anti-analysis

`rand` and `srand` follow glibc's default sequence seeded with 1, per run. `time` returns a
fixed Unix time (0, or the `time` option), also stored through a non-null argument at the
target pointer width. `signal` records Linux handlers and returns the previous one; `alarm`
replaces a pending timer and returns its duration. On x86-64 ELF, `int3` calls a `SIGTRAP`
handler and resumes after the breakpoint. `exit` flushes virtual files and stops; a call to
an exit-handler registration function stops with a diagnostic, and `_exit` is not modeled.

`antiAnalysis` sets `debuggerPresent`, `ptraceTracemeSucceeds`, `parentProcessId`,
`tracerProcessId`, `dumpable`, `preload` and `clockTicksPerInstruction`, for example
`{"antiAnalysis":{"debuggerPresent":true,"parentProcessId":42,"preload":"/lib/example.so"}}`.
By default `ptrace(PTRACE_TRACEME)` succeeds once, `getppid` returns 1,
`prctl(PR_SET_DUMPABLE)` succeeds, `getenv("LD_PRELOAD")` is unset, `/proc/self/status` and
`/proc/self/maps` have virtual contents, and debugger APIs return false. `rdtsc`, `rdtscp`,
`cntvct_el0`, `clock_gettime`, `gettimeofday`, `GetTickCount` and `QueryPerformanceCounter`
advance by `clockTicksPerInstruction` (default 1) per executed instruction. The report's
`antiAnalysis` lists the checks handled. Symbolic execution uses the same parent ID,
debugger answer, dumpability and first `PTRACE_TRACEME` result.

## Limits and errors

`stepLimit` defaults to 100000 IR statements plus model work units, including per-byte work.
`timeLimitMs` defaults to 1000 milliseconds, checked during execution and after lifting
rather than as a hard cutoff. Lifted code ranges are limited to 64 KiB, call depth to 128,
and single model memory operations to 16 MiB. With `trace`, repeated string instructions can
repeat an address. Unmapped reads, writes to protected memory, unavailable flags,
unsupported instructions or system calls, and operations needing external machine state
stop explicitly, naming the instruction and any accessed address; no missing value or call
result is guessed. Automatic string recovery supplies no stdin and runs no I/O models, so
input-dependent decoders need explicit emulation.

## Windows processes

x86-64 and i386 PE runs use a modeled process, with the same options in the CLI,
JavaScript, MCP and `--serve`.

### Process setup

An 8 KiB TEB at `tlsBase` is reached through GS on x86-64 and FS on i386. The PEB holds the
image base, process parameters, and loader lists with the main module, ntdll, kernel32,
kernelbase and imported DLLs. Modeled DLLs have read-only PE headers and export
directories. Named IAT entries, export walks, `GetProcAddress` (name or modeled ordinal),
`GetModuleHandleA/W` and `LoadLibraryA/W` use the same addresses; no host DLL is opened.
Unknown APIs stop with a DLL-qualified name unless `callReturns` or `skipCalls` handles
them. Main-module export forwarders, ordinal-only imports and DLL initialization routines
are unsupported. `apiCalls` lists DLL-qualified names and hexadecimal scalar arguments in
order; variadic CRT functions list fixed arguments only, and unknown signatures none.

### Process parameters

`windows: {commandLine, imagePath, environment}` defaults to `program.exe`,
`C:\\program.exe` and an empty environment. Strings are UTF-16; ANSI module names and
`GetCommandLineA` need ASCII. Environment names are case-insensitive; duplicates and
embedded NULs are rejected. `GetCommandLineA/W`, `GetEnvironmentStringsW` and
`FreeEnvironmentStringsW` expose them. Process metadata reserves heap space before guest
allocations, so reserve explicit heap buffers with initial `memory` writes. For fixtures
built by `sh tests/scripts/make_windows_emulation_fixtures.sh`:

```sh
velk --emulate target/windows-emulation-fixtures/x86_64.O0.exe process_parameters --emulation-options '{"windows":{"commandLine":"program.exe sample","environment":{"NAME":"value"}}}' --json
```

### Thread-local storage, threads and exit

The static TLS template and zero fill are set up before TLS callbacks run once with
`DLL_PROCESS_ATTACH`, before the selected function; their writes appear in the report.
`TlsAlloc`, `TlsFree`, `TlsGetValue` and `TlsSetValue` model 64 TEB slots.

`CreateThread` supports a null security descriptor, default stack size and zero flags.
Execution is sequential: a pending thread runs when `WaitForSingleObject` waits on it with
`INFINITE`, and a zero timeout reports it pending. Each thread has its own stack, TEB, last
error, static TLS and dynamic slots; callbacks get `DLL_THREAD_ATTACH` before the start
routine and `DLL_THREAD_DETACH` after it returns or calls `ExitThread`, with a null reserved
argument. `GetExitCodeThread` reports `STILL_ACTIVE` until completion. Finite or nested
waits, closing a pending thread's handle, and `ExitThread` on the initial thread stop with
a diagnostic.

`ExitProcess` runs TLS callbacks with `DLL_PROCESS_DETACH` and a non-null reserved argument,
then records the exit status. A loaded modeled CRT first flushes and closes its streams;
later CRT stdio writes nothing, and CRT-owned standard handles are closed, while other file
handles stay usable. Detach-time calls, failed writes included, stay in `apiCalls`. `exit`
first calls `atexit` and `_onexit` handlers in reverse order; direct `ExitProcess` does not.
Unstarted threads get no callbacks, and `ExitProcess` inside a detach callback stops. A plain
return from the selected function does not end the process.

### Time, process IDs and debugger checks

`GetCurrentProcessId` and `GetCurrentThreadId` return 1000 and 1001; pseudo-handles,
`ExitProcess` and the TEB last error are modeled. `Sleep` advances the clock without waiting,
and `Sleep(INFINITE)` stops. `GetTickCount`, `GetTickCount64`,
`QueryPerformanceCounter/Frequency` and `GetSystemTimeAsFileTime` share the instruction
clock at 1 GHz; `time` sets the FILETIME origin. PEB `BeingDebugged` and
`CheckRemoteDebuggerPresent` use `antiAnalysis.debuggerPresent` (default false);
`IsDebuggerPresent` reads the current PEB byte, including guest writes; `NtGlobalFlag` is
zero. PEB debugger reads and debugger and time API calls appear in `antiAnalysis`.

### C runtime

Imported msvcrt and ucrt functions use the C library models with their limits: memory,
string and allocation functions, integer formatting and scanning, and file streams.
`__acrt_iob_func` supplies UCRT's standard streams. UCRT formatting uses
`__stdio_common_vfprintf` and `__stdio_common_vsprintf`, and scanning
`__stdio_common_vsscanf` with unbounded NUL-terminated input; they require the default
locale and reject unsupported option bits. The string formatter accepts legacy termination
options for untruncated output and standard `snprintf` options for truncation.
`_crt_atexit` registers exit callbacks. Inline wrappers such as `printf`, `sprintf`,
`sscanf` and `atexit` are absent from the UCRT export table, so importing them fails at
setup. CRT file streams need binary modes; text translation, `realloc`, CRT startup and
immediate termination functions are unsupported.

### Heap and virtual memory

`GetProcessHeap` returns the PEB's heap handle. `HeapAlloc`, `HeapReAlloc` and `HeapFree`
track block sizes, including zero. Reallocation keeps retained bytes, `HEAP_ZERO_MEMORY`
zeroes added bytes, and `HEAP_REALLOC_IN_PLACE_ONLY` refuses moves; failure keeps the old
block and last error. Space comes from the 16 MiB heap and is not recycled. Invalid handles,
block pointers and unsupported flags stop; heap exceptions are unsupported. See
[HeapReAlloc](https://learn.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heaprealloc).

`VirtualAlloc` supports `MEM_RESERVE`, `MEM_COMMIT` and both, with 4 KiB pages, 64 KiB
reservation alignment and a separate 16 MiB total. `VirtualFree` supports decommit and
whole-reservation release at the original address; other addresses stop. Recommitted pages are zeroed.
`VirtualProtect` changes committed pages in one reservation and returns the first page's
old protection; a null old-protection pointer fails the call, and other invalid output
pointers stop at the API boundary. Read and write permissions are enforced for
`PAGE_NOACCESS`, `PAGE_READONLY`, `PAGE_READWRITE` and their execute variants. Executing
virtual memory, changing image or heap protection, output pointers in the changed region,
guard pages and other flags stop rather than report success. See
[VirtualAlloc](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc).

### Strings

`lstrlenA/W` count bytes or UTF-16 units, including unpaired surrogates, and return zero for
null. `MultiByteToWideChar` and `WideCharToMultiByte` support UTF-8 (65001) and ASCII with
CP_ACP (0) or 1252; other code pages and non-ASCII ANSI stop. Explicit lengths keep embedded
NULs, -1 includes the terminator, and zero capacity queries the size. Invalid flags or
parameters, short capacity and strict Unicode failures set the last error; otherwise invalid
UTF-8 or UTF-16 becomes U+FFFD. See
[MultiByteToWideChar](https://learn.microsoft.com/en-us/windows/win32/api/stringapiset/nf-stringapiset-multibytetowidechar)
and [WideCharToMultiByte](https://learn.microsoft.com/en-us/windows/win32/api/stringapiset/nf-stringapiset-widechartomultibyte).

### Files and console

`GetStdHandle` and the process parameters expose virtual standard handles. `WriteFile`,
`ReadFile`, `CreateFileA/W` and `CloseHandle` give synchronous access to `files`, shared with
CRT streams once handles are closed; holding both at once stops. Reads return short counts
at EOF and advance each handle's position; writes show in the report at once. Dispositions
1 to 5, generic read and write access and read/write sharing are modeled. Paths are ASCII,
case-insensitive, and treat both slashes alike. There is no host access, current directory,
directory model, security descriptor, asynchronous I/O or seeking; unsupported access,
attributes, sharing flags or relative path components stop. Read and write calls need a
count pointer. `WriteConsoleA/W` capture ASCII or valid UTF-16 (the W count in UTF-16 units)
from the virtual output handles, which act as consoles; the Wine comparison uses
`WriteFile` for redirected output. See
[CreateFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea).

### Registry

`windows.registry` supplies contents, such as
`{"HKEY_CURRENT_USER\\Software\\Example":{"Count":{"type":4,"bytes":[37,0,0,0]}}}`. The five
roots `HKEY_CLASSES_ROOT`, `HKEY_CURRENT_USER`, `HKEY_LOCAL_MACHINE`, `HKEY_USERS` and
`HKEY_CURRENT_CONFIG` and all parents of supplied keys exist. Names are ASCII and
case-insensitive; types are `REG_*` numbers and data raw bytes (UTF-16LE for strings).
`RegOpenKeyExA/W`, `RegQueryValueExA/W` and `RegCloseKey` read in the default view; queries
report type and size, return `ERROR_MORE_DATA` for short buffers, and keep the last error.
ANSI string queries need ASCII. Writes, enumeration, alternate views and `RegGetValue` are
unsupported. See
[RegQueryValueEx](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryvalueexa).
The fixture's `documented_registry` returns the supplied DWORD:

```sh
velk --emulate target/windows-emulation-fixtures/x86_64.registry.O0.exe documented_registry --emulation-options '{"windows":{"registry":{"HKEY_CURRENT_USER\\Software\\Example":{"Count":{"type":4,"bytes":[37,0,0,0]}}}}}' --json
```

### Exceptions

Access violations, integer division by zero and `int3` dispatch to i386 `fs:[0]` handlers
or x64 `.pdata` handlers, which may continue the search or resume by changing integer and
XMM registers and the instruction pointer in `CONTEXT`. Chains and unwind searches stop at
128 frames. Return addresses are searched at the continuation instruction, and a handler is
skipped when that starts a recognized x64 epilogue. x64 unwinding supports version-one stack
allocation, saved integer registers and frame pointers. Chained unwind records, exceptions
in prologues or epilogues, repeated instructions, large unscaled allocations, far
saved-register offsets, XMM saves, machine frames, nested exceptions, language-specific
handlers and other dispositions stop with a diagnostic, as do reads or changes of unmodeled
context fields such as flags, segment selectors, debug registers and x87 state. The virtual
`ContextRecord` is not exposed. Invalid pointers to API models stop at the API boundary.
Undefined context bits stay undefined after handler changes.

## Unpacking Linux ELF and Windows PE files

```sh
velk --unpack -D packed.elf main
velk --unpack --iocs packed.elf
velk --unpack --strings packed.elf
velk --unpack --save-unpacked recovered.elf --sections packed.elf
velk --unpack --unpack-at 0x401200 -D packed.elf main
```

Unpacking supports Linux ELF on x86-64, i386 and AArch64, and Windows PE on x86-64 and i386.
Emulation stops before executing an address written during the run, or before the mapped
`--unpack-at` address. The report gives entry, stop address, steps, reason, mapped,
written and executed regions, and `newEntry` when written code or the requested address is
reached; otherwise it reports `no unpacking observed`. The CLI prints it to standard error,
and `--save-unpacked` writes the rebuilt image, in the input's format, to a new path.
JavaScript, MCP and `--serve` expose it as `b.unpacking`; limits go in the `unpack` option:

```js
const b = velk.open("packed.elf", {
  cache: false,
  unpack: {stepLimit: 1000000, memoryLimit: 67108864, timeLimitMs: 5000}
});
JSON.stringify(b.unpacking, null, 2);
```

`stopAddress` is optional. Defaults are 1,000,000 IR statements, 64 MiB of distinct written
bytes and saved mapped bytes, and 5,000 milliseconds; maximums are 10,000,000, 256 MiB and
60,000.

An ELF rebuild keeps the input's load regions with emulation's writes applied, and adds
written heap pages as executable load regions, but not stack or TLS data. Writes to the
image are allowed, and `mprotect` is modeled without touching host protection.

A PE runs in the modeled process with calls skipped: `LoadLibraryA/W` gives any library a
modeled image, `GetProcAddress` gives any name its own address there, and `VirtualProtect`
on an image section succeeds and reports its old protection. Modeled libraries list every
function with a known prototype, and unmodeled ones return zero, so import lookup by hashed
export names works. The rebuilt PE keeps the headers and sections with memory's final bytes
and uses the stop address as entry point. Words holding addresses of modeled functions are
imports resolved at run time; consecutive ones of a library become one entry of an import
table placed, with the input's imports, in a separate `.idata` section, so recovered code
calls imports by name. Without header room for that section, the words stay as they are.
Data after the last section follows the rebuilt sections, and a signature directory that
pointed into it is cleared.

Code copied into `VirtualAlloc` memory runs from memory as reached, and emulation stops at
the first written address reached in the image; the allocation is not part of the output.
If control reaches written code in an allocation that starts with PE headers (a mapped inner
program), the output is that program alone, based at its mapped address with its imports
listed once. An original entry point left in allocated memory otherwise is not recovered;
emulation runs to another limit and reports no unpacking.

## Tests

`cargo test --release --test emulation -- --test-threads 3` builds C fixtures with
`tests/scripts/make_emulation_fixtures.sh` at `-O0` and `-O2` without automatic
vectorization, as ELF for x86-64, AArch64, x86-32, ARM32 and Thumb. It compares return
values and buffers with compiled C and full reports across the library, CLI, both
JavaScript entry points and MCP; on macOS it also emulates the arm64 and x86-64 reference
executables. It runs this document's CLI and JavaScript examples. A Windows ARM64 fixture
checks printing and scanning a 32-bit `long` with 64-bit pointers through explicit import
targets, since process setup is limited to x86-64 and i386.

Windows tests compile both architectures at `-O0` and `-O2`, check process state, export
calls, heap contents, virtual-memory transitions and rejected accesses, and compare reports
across interfaces; page alignment has SMT checks and concrete overflow cases.
`windows_matches_wine` compares stdout, stderr, exit codes and file bytes of the process,
memory, string, file, registry and CRT fixtures with Wine, including memory checksums and
conversion results, with CRLF normalized. It sets up a prefix and runtime directory under
`target/`, skips native comparisons with a reason when Wine cannot start, disables the crash
debugger, gives each Wine call a 45-second timeout with file-backed output, and collects all
differences before failing. Cases the shared fixture does not pass to Wine have separate
emulation tests: registry open option bit `1`
([RegOpenKeyEx](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regopenkeyexa)
accepts zero or `REG_OPTION_OPEN_LINK`), closing a non-registry handle
([RegCloseKey](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regclosekey)
needs an open key), and querying supplied unterminated data
([RegSetValueExW](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regsetvalueexw)
requires a counted terminator). Conversion parameter checks where Wine is more permissive
than Windows are skipped. To compare saved executables with adjacent `.exe.stdout` and
`.exe.status` files, run `uv run tools/compare_windows_reference.py target/wine-reference`;
it reports every stdout or exit-status difference and, for registry captures containing the
three separate cases, compares only the shared ones.
