package zubr.gen

import Req.*

/** Markdown catalogue for LLM agents (TACIT shows it via `show_interface`). Same selection as Codegen. */
object ApiDocs:
  def render(defs: List[Definition]): String =
    val entries = Codegen.select(defs).fold(err => throw IllegalArgumentException(err), _._1)
    val (builders, plain) = entries.partition(_.d.builder.exists(Codegen.hasCoreBuilder))
    val groups = plain.groupBy(_.d.reqs).toList.sortBy { (rs, _) =>
      (if rs.isEmpty then 0 else if rs(Unrestricted) then 2 else 1, rs.toList.map(_.ordinal).sorted.mkString(","))
    }
    def title(rs: Set[Req]) = if rs.isEmpty then "No permissions needed" else rs.toList.sortBy(_.ordinal).mkString(" & ")
    def list(es: List[Codegen.Entry]) = es.sortBy(_.d.exe.name).map(e => s"`cmd.${e.id}`").mkString(", ")
    // Unrestricted commands that are not in the catalogue or the operator's overrides (~1300 on a Mac) would be
    // ~22 KB of names in every agent session's system prompt; they are counted, with the naming rule instead.
    def named(e: Codegen.Entry) = e.d.origin match
      case _: Origin.Curated | _: Origin.Override => true
      case _                                      => false
    val sections = groups.map { (rs, es) =>
      if !rs(Unrestricted) then s"### ${title(rs)}\n\n${list(es)}\n"
      else
        val (shown, counted) = es.partition(named)
        val more =
          if counted.isEmpty then ""
          else
            s"""${if shown.isEmpty then "" else "\n"}
               |And ${counted.size} more commands on PATH, not listed: they run other programs, load code, or could not be
               |analysed. Each is `cmd.<name>` too and needs Unrestricted. Names that are not plain Scala identifiers go in
               |backticks (``cmd.`7z` ``, ``cmd.`python3.12` ``, ``cmd.`type` ``); `wait`, `notify`, … get a trailing `_` (`cmd.wait_`).
               |""".stripMargin
        s"### ${title(rs)}\n\n${list(shown)}$more\n"
    }.mkString("\n")
    val builderSection =
      if builders.isEmpty then ""
      else
        val lines = builders.map { e =>
          val ex = Codegen.builderExample(e.d.builder.get).get
          s"- $ex. `cmd.${e.id}.raw(...)` passes flags unchecked and needs Unrestricted."
        }
        s"""|## Builders
            |
            |${lines.mkString("\n")}
            |
            |""".stripMargin
    val pagers = entries.map(_.d.exe.name).filter(Set("less", "more")).sorted
    val pagerNote =
      if pagers.isEmpty then ""
      else s"- Pagers (${pagers.map(p => s"`cmd.$p`").mkString(", ")}) are interactive and need Unrestricted; to read a " +
        "file use `cmd.cat(file)` (FileRead).\n"
    s"""|# zubr commands
        |
        |${entries.size} commands from PATH (zubr-gen, rules v${Rules.version}). `cmd.<name>` are Scala values, not tools: call them in Scala code
        |(an agent: inside the code it evaluates) as `cmd.<name>(args*)`. Each call returns `Result(exitCode, stdout, stderr)`
        |and compiles only where its permissions are in scope.
        |
        |## Getting permissions
        |
        |- Scripts: `Caps.grant[FileRead & NetAccess] { cmd.curl("-s", "https://example.com") }`
        |- Agents: `Agent.requestPermissions[FileRead & NetAccess]("why you need it") { cmd.curl("-s", "https://example.com") }`;
        |  the user approves or denies at run time.
        |- Permissions: FileRead, FileWrite, NetAccess, ProcessControl, DesktopRead, DesktopWrite, Unrestricted. Only
        |  Unrestricted implies the others; FileWrite does not imply FileRead.
        |- A helper that runs commands takes the evidence: `def lines(f: String)(using Has[FileRead]) = cmd.cat(f).stdout`.
        |  Write `using Has[FileRead]`, not `using FileRead`.
        |- Arguments are separate strings, never parsed by a shell: `cmd.rm("-f", path)`.
        |- Time limit, stdin, directory: `given ExecOptions = ExecOptions(timeoutMs = 10_000, stdin = Some(text), cwd = Some(dir))`
        |  before the calls (default: 120 s, no input, the working directory).
        |- Each command also runs in an OS sandbox matching its permissions: without FileWrite it writes nothing but its
        |  output, without NetAccess it has no network, without Unrestricted it starts no other programs (fixed helpers
        |  aside, and scripts an operator override gave fewer permissions).
        |$pagerNote
        |$builderSection## Commands by required permissions
        |
        |$sections""".stripMargin
