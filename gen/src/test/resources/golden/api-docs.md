# zubr commands

9 commands from PATH (zubr-gen, rules v3). `cmd.<name>` are Scala values, not tools: call them in Scala code
(an agent: inside the code it evaluates) as `cmd.<name>(args*)`. Each call returns `Result(exitCode, stdout, stderr)`
and compiles only where its permissions are in scope.

## Getting permissions

- Scripts: `Caps.grant[FileRead & NetAccess] { cmd.curl("-s", "https://example.com") }`
- Agents: `Agent.requestPermissions[FileRead & NetAccess]("why you need it") { cmd.curl("-s", "https://example.com") }`;
  the user approves or denies at run time.
- Permissions: FileRead, FileWrite, NetAccess, ProcessControl, DesktopRead, DesktopWrite, Unrestricted. Only
  Unrestricted implies the others; FileWrite does not imply FileRead.
- A helper that runs commands takes the evidence: `def lines(f: String)(using Has[FileRead]) = cmd.cat(f).stdout`.
  Write `using Has[FileRead]`, not `using FileRead`.
- Arguments are separate strings, never parsed by a shell: `cmd.rm("-f", path)`.
- Time limit, stdin, directory: `given ExecOptions = ExecOptions(timeoutMs = 10_000, stdin = Some(text), cwd = Some(dir))`
  before the calls (default: 120 s, no input, the working directory).
- Each command also runs in an OS sandbox matching its permissions: without FileWrite it writes nothing but its
  output, without NetAccess it has no network, without Unrestricted it starts no other programs (fixed helpers
  aside, and scripts an operator override gave fewer permissions).

## Builders

- `cmd.find(".").name("*.log").run()` needs FileRead; `.delete` adds FileWrite; `.exec(cmd.rm)` adds what `cmd.rm` needs (with arguments, `{}` for the file: `.exec(cmd.cp, "{}", "backup/")`; find exits 1 if the command failed on any file, for grep: a file without a match); also `.files`/`.dirs`, `.iname`, `.path`, `.maxDepth(n)`, `.mtime("-7")`. `cmd.find.raw(...)` passes flags unchecked and needs Unrestricted.

## Commands by required permissions

### No permissions needed

`cmd.echo`

### FileRead

`cmd.diff`, `cmd.jq`, `cmd.which`

### FileRead & FileWrite

`cmd.xz`

### FileRead & FileWrite & NetAccess

`cmd.curl`

### FileWrite

`cmd.rm`

### Unrestricted

`cmd.git`
