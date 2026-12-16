package zubr.gen

import Req.*

/** Generated source plus non-fatal problems (skipped commands) and the definitions actually generated. */
final case class Generated(source: String, warnings: List[String], kept: List[Definition] = Nil)

/** Scala source for `object cmd` from the definitions.
 *  Every name the generated code uses is fully qualified, so a command called `String`, `Exec` or `zubr`
 *  cannot shadow it. Messages list all requirements, which one is missing, and both ways to get them.
 */
object Codegen:
  /** One command that made it into the output. */
  final case class Entry(d: Definition, id: String, path: String)

  private val keywords = Set("abstract", "case", "catch", "class", "def", "do", "else", "enum", "export", "extends",
    "false", "final", "finally", "for", "given", "if", "implicit", "import", "lazy", "match", "new", "null", "object",
    "override", "package", "private", "protected", "return", "sealed", "super", "then", "this", "throw", "trait", "true",
    "try", "type", "val", "var", "while", "with", "yield", "macro", "forSome",
    // soft keywords and modifiers: backticked to be safe
    "as", "derives", "end", "extension", "infix", "inline", "opaque", "open", "transparent", "using", "erased",
    "tracked", "into", "update", "consume", "throws")
  /** Members of Object/Any: a command named like this would make calls ambiguous (e.g. `wait`). `_root_`:
   *  inside `object cmd` it would shadow the `_root_` every generated name starts with.
   */
  private val objectMembers = Set("wait", "notify", "notifyAll", "getClass", "hashCode", "toString", "equals", "clone",
    "finalize", "synchronized", "eq", "ne", "asInstanceOf", "isInstanceOf", "##", "_root_")
  private val Plain = "[A-Za-z_][A-Za-z0-9_]*".r

  /** A builder implemented in core: emitted factory methods, doc text, the raw-flag risk and typed-call hint
   *  named in `.raw` errors, and the api-docs example.
   */
  final case class CoreBuilder(factories: String, needs: String, risk: String, hint: String, example: String)
  private val Q = "_root_.zubr.builders"
  private def coreBuilder(name: String, p: String): Option[CoreBuilder] = name match
    case "find" => Some(CoreBuilder(
      s"    def apply(root: $Str): $Q.FindQuery = $Q.FindQuery.start($p, root)\n",
      "FileRead for cmd.find(root), plus what each step adds",
      "-exec/-delete", "cmd.find(root).name(...).run()",
      """`cmd.find(".").name("*.log").run()` needs FileRead; `.delete` adds FileWrite; `.exec(cmd.rm)` adds what `cmd.rm` needs (with arguments, `{}` for the file: `.exec(cmd.cp, "{}", "backup/")`; find exits 1 if the command failed on any file, for grep: a file without a match); also `.files`/`.dirs`, `.iname`, `.path`, `.maxDepth(n)`, `.mtime("-7")`"""))
    case "sort" => Some(CoreBuilder(
      s"    def apply(files: $Str*): $Q.SortQuery = $Q.SortQuery.start($p, files)\n",
      "FileRead & FileWrite for cmd.sort(files*)...run() (temporary files)",
      "--compress-program", "cmd.sort(files*).numeric.output(file).run()",
      """`cmd.sort("a.txt").numeric.reverse.unique.output("b.txt").run()` needs FileRead & FileWrite (sort writes temporary files); by field: `.separator(',').key("2,2n")`"""))
    case "tar" => Some(CoreBuilder(
      s"    def list(archive: $Str): $Q.TarList = $Q.TarQuery.list($p, archive)\n" +
        s"    def create(archive: $Str, files: $Str*): $Q.TarWrite = $Q.TarQuery.create($p, archive, files)\n" +
        s"    def extract(archive: $Str, into: $Str): $Q.TarWrite = $Q.TarQuery.extract($p, archive, into)\n",
      "FileRead for cmd.tar.list, FileRead & FileWrite for cmd.tar.create/extract",
      "--use-compress-program", "cmd.tar.list(archive) / create(archive, files*) / extract(archive, into), then .gzip/.bzip2/.xz and .run()",
      """`cmd.tar.list("t.tgz").run()` needs FileRead; `cmd.tar.create("t.tgz", "dir").gzip.run()` and `cmd.tar.extract("t.tgz", "out").run()` need FileRead & FileWrite (`.gzip`/`.bzip2`/`.xz`)"""))
    case "zip" => Some(CoreBuilder(
      s"    def apply(archive: $Str, files: $Str*): $Q.ZipQuery = $Q.ZipQuery.start($p, archive, files)\n",
      "FileRead & FileWrite for cmd.zip(archive, files*)...run()",
      "-TT", "cmd.zip(archive, files*).recursive.run()",
      """`cmd.zip("out.zip", "dir").recursive.quiet.run()` needs FileRead & FileWrite"""))
    case _ => None
  /** Catalog builders that core implements; others would be emitted as plain commands. */
  private[gen] def hasCoreBuilder(name: String): Boolean = coreBuilder(name, "").isDefined
  private[gen] def builderExample(name: String): Option[String] = coreBuilder(name, "").map(_.example)

  def ident(name: String): Either[String, String] =
    if name.isEmpty || name == "_" || name.exists(c => c == '`' || c.isControl || c.isWhitespace) then
      Left(s"'${printable(name)}' cannot be a Scala identifier")
    else if objectMembers(name) then ident(name + "_")
    else if Plain.matches(name) && !keywords(name) then Right(name)
    else Right(s"`$name`")

  /** The binary the generated code execs: the invoked path (keeps argv[0], e.g. gunzip → gzip, sh → bash in
   *  POSIX mode), except after an xcrun shim or thin wrapper: then the analysed target, so a later
   *  `xcode-select -s` cannot silently swap the program.
   */
  def execPath(e: Exe): String =
    e.via.collect { case Hop.XcrunShim(t) => t; case Hop.ShellWrapper(t) => t }.lastOption.getOrElse(e.invoked)

  /** Identifiers, skips and clashes — shared by `render` and `ApiDocs` so both describe the same commands. */
  def select(defs: List[Definition]): Either[String, (List[Entry], List[String])] =
    val warnings = List.newBuilder[String]
    val mapped = defs.flatMap { d =>
      val path = execPath(d.exe)
      ident(d.exe.name) match
        case Left(why) => warnings += s"skipped: $why"; None
        case Right(_) if !path.startsWith("/") || path.exists(_.isControl) =>
          warnings += s"skipped ${d.exe.name}: unusable path '${printable(path)}'"; None
        case Right(id) => Some(Entry(d, id, path))
    }
    val dups = mapped.groupBy(_.id).collect { case (id, es) if es.size > 1 => s"$id (from ${es.map(_.d.exe.name).mkString(", ")})" }
    if dups.nonEmpty then Left(s"duplicate identifiers after mapping: ${dups.toList.sorted.mkString("; ")}")
    else
      val firstByFold = scala.collection.mutable.LinkedHashMap.empty[String, Entry]
      for e <- mapped do
        // Character.toLowerCase: locale-independent (String.toLowerCase() follows the default locale, e.g. tr),
        // and available on Scala Native, which has no java.util.Locale.
        val k = e.id.stripPrefix("`").stripSuffix("`").map(Character.toLowerCase)
        firstByFold.get(k) match
          case Some(first) =>
            warnings += s"skipped ${e.d.exe.name} (${e.d.exe.invoked}): differs only in case from ${first.d.exe.name} " +
              "(class files would collide on a case-insensitive filesystem)"
          case None => firstByFold(k) = e
      Right((firstByFold.values.toList.sortBy(_.d.exe.name), warnings.result()))

  /** `pin`: the sha256 a binary had at gen time (`zubr gen --pin`), checked when a command is called (builders:
   *  when made). None: unpinned (not asked for, or the binary is not readable).
   */
  def render(defs: List[Definition], pin: String => Option[String] = _ => None): Either[String, Generated] =
    select(defs).map { (entries, warnings) =>
      def at(e: Entry) = pin(e.path).fold(lit(e.path))(h => s"_root_.zubr.Pin.checked(${lit(e.path)}, ${lit(h)})")
      val body = entries.map(e => if e.d.builder.exists(hasCoreBuilder) then builder(e, at(e)) else command(e, at(e)))
        .mkString("\n")
      val src =
        s"""|// Generated by zubr-gen (rules v${Rules.version}). Do not edit: regenerate instead.
            |package zubr
            |
            |/** Executables on PATH as typed commands. Each doc comment lists what a command requires and why. */
            |@_root_.scala.caps.assumeSafe
            |object cmd:
            |$body""".stripMargin
      Generated(src, warnings, entries.map(_.d))
    }

  // ---- emitters ----
  private val Has    = "_root_.zubr.Has"
  private val Str    = "_root_.java.lang.String"
  private val Res    = "_root_.zubr.Result"
  private val NotFnd = "@_root_.scala.annotation.implicitNotFound"

  private def reqList(rs: Set[Req]) = rs.toList.sortBy(_.ordinal)
  private def show(rs: Set[Req]) = reqList(rs).mkString(" & ")

  private val Opts      = "_root_.zubr.ExecOptions"
  private val OptsParam = s"o: $Opts = $Opts.Default"

  /** The command as the sandbox sees it (`zubr.Exec.Target`), without the exec limit for a script or a command that
   *  tests executability.
   *  @param e the command
   *  @param p the expression for its binary
   *  @return the expression
   */
  private def target(e: Entry, p: String): String =
    val perms  = reqList(e.d.reqs).map(r => s"\"$r\"")
    val helper = e.d.spawns ++ e.d.exe.via.collect { case Hop.ShTrampoline(t) => t } // /bin/sh execs the selected shell
    val spawns = if helper.isEmpty then "" else s".spawning(${helper.map(lit).mkString(", ")})"
    val unlimited = !e.d.reqs(Unrestricted) && (e.d.probesExec || e.d.exe.kind != ExeKind.MachO)
    s"_root_.zubr.Exec.target(${(p :: perms).mkString(", ")})$spawns${if unlimited then ".withoutExecLimit" else ""}"

  private def command(e: Entry, p: String): String =
    val atoms = reqList(e.d.reqs)
    val all   = show(e.d.reqs)
    val head  = s"  /** ${doc(e, if atoms.isEmpty then "nothing" else all)} */\n  object ${e.id} extends _root_.zubr.Command:\n" +
      s"    private def target = ${target(e, p)}\n"
    if atoms.isEmpty then
      head +
        s"    def apply(args: $Str*)(using $OptsParam): $Res = _root_.zubr.Exec.run(target, args, o)\n" +
        s"    given canRun: _root_.zubr.CanRun[this.type] = _root_.zubr.CanRun.make(target, () => ())\n"
    else
      val ps     = atoms.indices.map(i => s"p${i + 1}")
      val hint   = s"Wrap the call: Caps.grant[$all] { ... } (scripts) or Agent.requestPermissions[$all](\"why\") { ... } (agents)."
      val params = atoms.zip(ps).map { (a, pi) =>
        val missing = if atoms.size > 1 then s" ($a missing)" else ""
        val why     = if a == Unrestricted then s" Why: ${reason(e.d.origin)}." else ""
        s"        $NotFnd(${lit(s"cmd.${e.id} requires $all$missing.$why $hint")}) $pi: $Has[_root_.zubr.$a]"
      }.mkString(",\n")
      // Each evidence is passed/checked WITH the permission it stands for (P is erased).
      val extra = atoms.zip(ps).drop(4).map((a, pi) => s"$pi.check(\"$a\"); ").mkString // Exec.run: up to 4
      val run   = s"_root_.zubr.Exec.run(target, args, o, ${atoms.zip(ps).take(4).map((a, pi) => s"$pi, \"$a\"").mkString(", ")})"
      val usingPs = atoms.zip(ps).map((a, pi) => s"$pi: $Has[_root_.zubr.$a]").mkString(", ")
      head +
        s"    def apply(args: $Str*)(using\n$params,\n        $OptsParam\n    ): $Res =\n" +
        s"      ${if extra.isEmpty then run else s"{ $extra$run }"}\n" +
        // `this.type`, not `<id>.type`: inside `object apply` / `object canRun` the name means the member.
        s"    given canRun(using $usingPs): (_root_.zubr.CanRun[this.type]^{${ps.mkString(", ")}}) =\n" +
        s"      _root_.zubr.CanRun.make(target, () => { ${atoms.zip(ps).map((a, pi) => s"$pi.check(\"$a\")").mkString("; ")} })\n"

  private def builder(e: Entry, p: String): String =
    val b = coreBuilder(e.d.builder.get, p).get
    val msg = s"cmd.${e.id}.raw(...) passes raw flags (could be ${b.risk}), so it requires Unrestricted. " +
      s"Prefer the typed builder: ${b.hint}"
    s"  /** ${doc(e, s"${b.needs}; Unrestricted for cmd.${e.id}.raw(...)")} */\n" +
      s"  object ${e.id}:\n" + b.factories +
      s"    def raw(args: $Str*)(using\n        $NotFnd(${lit(msg)}) p1: $Has[_root_.zubr.Unrestricted],\n" +
      s"        $OptsParam\n" +
      s"    ): $Res = _root_.zubr.Exec.run(_root_.zubr.Exec.target($p, \"Unrestricted\"), args, o, p1, \"Unrestricted\")\n"

  private def doc(e: Entry, requires: String): String =
    val onPath   = if e.path != e.d.exe.invoked then s" (on PATH as ${e.d.exe.invoked})" else ""
    val resolved = if e.d.exe.resolved != e.path then s" (resolved: ${e.d.exe.resolved})" else ""
    val source = e.d.origin match
      case Origin.Curated(s)          => s"curated ($s)"
      case Origin.Inferred(ev)        => s"inferred: ${if ev.isEmpty then "no relevant imports" else ev.take(5).mkString("; ")}"
      case Origin.Fallback(why)       => s"fallback to Unrestricted: $why"
      case Origin.Override(prev, f)   => s"operator override in $f (was ${if prev.isEmpty then "nothing" else show(prev)})"
    sanitize(s"${e.d.exe.name} — requires: $requires. Binary: ${e.path}$onPath$resolved. Source: $source.")

  /** Short reason shown in the compile error for Unrestricted commands (so an agent can pick another tool).
   *  `$` is dropped: implicitNotFound interprets `${...}`.
   */
  private def reason(o: Origin): String =
    val r = o match
      case Origin.Curated(s)        => s"curated ($s)"
      case Origin.Inferred(ev)      => s"inferred (${ev.headOption.getOrElse("no evidence").stripPrefix("Unrestricted: ")})"
      case Origin.Fallback(why)     => s"fallback: $why"
      case Origin.Override(_, f)    => s"operator override in $f"
    printable(r).replace("$", "").take(160)

  /** Doc text must not end or open a (nested) comment, nor span lines. */
  private def sanitize(s: String) = printable(s).replace("*/", "* /").replace("/*", "/ *")
  private def printable(s: String) = s.map(c => if c.isControl then ' ' else c)

  private def lit(s: String): String =
    "\"" + s.flatMap { case '\\' => "\\\\"; case '"' => "\\\""; case c => c.toString } + "\""
