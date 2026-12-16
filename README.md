# zubr

Typed access to the commands on your `PATH` for Scala 3 scripts and agent code. zubr generates one entry per command
(`cmd.rm`, `cmd.find`, ...) that compiles only where the permissions it needs (`FileRead`, `FileWrite`, `NetAccess`,
...) are granted. Each command runs in a macOS sandbox: no writes without `FileWrite`, no network without `NetAccess`.

## Build

Needs macOS, sbt, [scala-cli](https://scala-cli.virtuslab.org) and clang (for the native binary).

```sh
sbt core/publishLocal      # zubr-core, which scripts are compiled against
sbt cliNative/nativeLink   # the CLI: native/cli/target/scala-3.9.0/zubr
```

## Write a script

```scala
import zubr.*

@main def cleanup(dir: String): Unit =
  val r = Caps.grant[FileRead & FileWrite] {
    cmd.find(dir).name("*.tmp").exec(cmd.rm).run()
  }
  sys.exit(r.exitCode)
```

Without `FileWrite` in the grant, the script does not compile.

## Run it

```sh
zubr run cleanup.scala -- cache
```

Commands write only in the working directory (unless it is your home) and temp dirs, and never touch common secrets
(`.ssh`, `.aws`, `.env`, ...); `--allow-write DIR`, `--allow-read .ssh` and `--no-sandbox` relax that.
`zubr gen --only find,rm` writes `.zubr/Commands.scala` and `.zubr/api-docs.md` for a project that compiles them
itself. `zubr --help` lists every option.
