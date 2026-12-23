# gitleaks-blood

[gitleaks](https://github.com/gitleaks/gitleaks), which finds secrets in code, in
[Blood](https://github.com/anomalyco/blood). A port of v8.30.1: libraries, and a thin `gitleaks` command around them.

It takes the same arguments, configs, baselines and ignore files, finds the same secrets and prints the same text, so
you can swap the binary. It is much faster:

| Scan | original | Blood |
|---|---|---|
| Kubernetes, 26,237 files | 6.2 s | 0.22 s |
| One small file | 180 ms | 2.8 ms |

It also reads `.env.schema` files, with a port of the parser of [varlock](https://github.com/dmno-dev/varlock).

Blood is pre-alpha. This was built and tested with Blood 0.0.19 on macOS arm64 and on Linux.

## Install

```sh
git clone https://github.com/Siemko/gitleaks-blood && cd gitleaks-blood
blood pkg fetch
blood build --release gitleaks_cli.main -o build/gitleaks
```

Put `build/gitleaks` on your `PATH`. The [original's README](https://github.com/gitleaks/gitleaks#usage) covers every
command and the config.

```sh
gitleaks dir .                    # files
gitleaks git .                    # the whole history
gitleaks git --staged .           # what is about to be committed
gitleaks schema .env.schema       # the schema as JSON; not in the original
```

`gitleaks schema` prints what `parseEnvSpecDotEnvFile` returns, as `JSON.stringify` writes it. Mistakes come out as
`FILE:LINE:COLUMN: message`, with exit code 1. Of varlock this is only the parser: loading, checking and encrypting
values isn't here.

## Use the libraries

`gitleaks` reads time zone files through Blood's `time` package. Allow that in your `package.blood`, and `ffi`:

```blood
    ffi: Ffi {}
    grants: [Grant { via: ["gitleaks", "time"], caps: [.Fs] }]
```

```sh
blood pkg add github:Siemko/gitleaks-blood@v8.30.1 --name gitleaks --path gitleaks --caps .Clock,.Env,.Fs,.Process,.Random,.Scheduler --allow-ffi
blood pkg add github:Siemko/gitleaks-blood@v8.30.1 --name envspec --path envspec --caps .Process
```

```blood
namespace app

pub fn main() fails { gitleaks.BadConfig, envspec.SyntaxError, std.sys.IoError } {
    provide { std.sys.Host, std.os.Libc, gitleaks.FileSys, std.tasks.PoolTasks } {
        let logs = gitleaks.Logs.new(.Warn)
        let config = gitleaks.Config.default(mut logs)?
        let detector = gitleaks.Detector.new(move config, gitleaks.Options {})
        for f in detector.scan_path(std.bytes.of_str("."), .Warn).findings {
            std.sys.Stdio.write_out("${f.rule} ${std.text.from_utf8_lossy(f.file)}:${f.start_line}\n")?
        }

        let schema = envspec.parse("# @required @type=url\nAPI_URL=https://example.com\n")?
        for item in schema.items() {
            for d in item.decorators() { std.sys.Stdio.write_out("${item.key}: ${d.text()}\n")? }
        }
    }
}
```

| Package | |
|---|---|
| `gitleaks` | configs, rules, scanning files, text and git, archives, reports and report templates |
| `envspec` | reading, changing and writing `.env` files with schema comments |
| `goregexp` | regular expressions that match exactly what Go's `regexp` matches |
| `cli` | what only a command needs: arguments, help, output |

## Why it is fast

- The words of all rules are looked up in one pass, and a rule then only looks near its words.
- Patterns become automata, built while they run and only as far as the text needs.
- Every core scans. Long files are cut into parts at the places where the original would cut them.
- Git history is split between several `git log` processes. Most of the time left is git's own.

## What differs

- **The regex engine.** Released binaries of gitleaks use RE2, a build from source uses Go's `regexp`. They disagree
  about text that isn't valid UTF-8 and about newer Unicode characters. The port follows Go's `regexp`, with the
  tables of Unicode 16.
- **Order.** Findings come sorted by path. The original's order changes from run to run.
- **Report templates.** `genPrivateKey`, the functions for certificates, `buildCustomCert`, `bcrypt` and `htpasswd`
  say that they aren't supported yet. `keys` and `values` are sorted, which is random in Go.
  Putting a map into itself with `set` is an error instead of a crash. A time printed with a verb that doesn't fit
  shows `<nil>` where Go shows its tables for the time zone.
- **`--diagnostics`** checks its arguments, but can't write Go's profiles.
- **Archives**, which are only read with `--max-archive-depth`. Some broken ones crash the original or hang it forever:
  lzip files that are cut off, and RAR files that are cut off or have an altered header. Here they count as broken.
  In a RAR or 7z file, a packed file that isn't read to its end can change where the next one is cut into chunks, and
  messages about a damaged RAR inside another RAR, or about damaged LZMA in a 7z file, can be missing or worded
  differently.
- **Schemas.** Brackets can be nested 1,000 deep. Some error messages show characters that are new in Unicode 17
  differently.

Some oddities are kept on purpose, as the findings depend on them. The original takes every file for an archive that
has `.br`, `.gz` or `.zip` anywhere in its name, such as `config.browser.ts`, and skips it without a word.

On Linux, what the original finds in archives in git history can change from run to run, as it depends on how fast git
writes. The port always gives the same answer, one of those. The comparison allows for this.

Windows isn't supported.

## Tests

```sh
blood check && blood test
compare/run.py --ref ORIGINAL --src GITLEAKS_SOURCE
```

- **The originals' tests.** All tests of gitleaks run here on the same data, with the examples of every rule, and so do
  those of `@env-spec/parser`.
- **`compare/run.py`** starts the original and the port with the same input and compares output, messages, exit codes
  and reports. ORIGINAL is gitleaks 8.30.1 built from source with Go 1.24. The cases cover arguments, configs,
  templates, files, archives, git, broken input and random data. `--seed` and `--count` make new ones.
- **`compare/regexp`** compares the regex engine with Go's on random patterns: 1.7 million cases, no difference.
- **`compare/envspec`** compares the schema parser with the original on random files: 1.3 million, no difference.

Both also gave the same findings on 20 GB of real projects and the history of eight repositories.

## Benchmarks

`bench/run.sh` needs Python 3, git, gitleaks 8.30.1 and [hyperfine](https://github.com/sharkdp/hyperfine) 2.

Medians of 10 runs on an Apple M5 Pro, against the released binary of gitleaks 8.30.1, with everything in the disk cache:

| Scan | original | Blood | | original CPU | Blood CPU |
|---|---|---|---|---|---|
| Kubernetes 1.32.0, 26,237 files | 6,239 ms | 223 ms | 28x | 81.1 s | 3.0 s |
| Source of gitleaks | 294 ms | 10.1 ms | 29x | 454 ms | 26 ms |
| One small file | 180 ms | 2.8 ms | 64x | 187 ms | 3 ms |
| Git history of gitleaks | 492 ms | 177 ms | 3x | 1.6 s | 1.2 s |

A gitleaks built from source, with Go's `regexp`, can be much slower still: 4.4 GB of projects took it 141 s, and this
one 1.3 s. A history scan mostly waits for git.

## License

MIT, as [gitleaks](LICENSE) and [varlock](LICENSE.varlock).
