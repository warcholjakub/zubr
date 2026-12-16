package zubr.gen

import scala.concurrent.duration.*
import zubr.testkit.CompileHarness
import Req.*
import Sample.d

class CodegenSuite extends munit.FunSuite:
  override val munitTimeout = 15.minutes

  private def gen(defs: List[Definition]): String =
    Codegen.render(defs) match
      case Right(r) => r.source
      case Left(e)  => fail(s"codegen failed: $e")
  private lazy val golden = gen(Sample.golden)
  private def compile(snippet: String, lib: String = golden, flags: List[String] = CompileHarness.cc) =
    CompileHarness.compile(snippet, flags, List(lib))

  // ---- identifiers ----
  test("identifier mapping"):
    val cases = List(
      "ls" -> Right("ls"), "g++" -> Right("`g++`"), "7z" -> Right("`7z`"), "[" -> Right("`[`"),
      "python3.12" -> Right("`python3.12`"), "type" -> Right("`type`"), "end" -> Right("`end`"), "given" -> Right("`given`"),
      "this" -> Right("`this`"), "macro" -> Right("`macro`"),
      "wait" -> Right("wait_"), "toString" -> Right("toString_"), "getClass" -> Right("getClass_"),
      "a_b" -> Right("a_b"), "Foo" -> Right("Foo"))
    for (n, want) <- cases do assertEquals(Codegen.ident(n), want, n)
    for n <- List("a`b", "_", "a b\tc") do assert(Codegen.ident(n).isLeft, n)

  test("duplicate identifiers after mapping are an error; case-only clashes keep the first and warn"):
    val dup = Codegen.render(List(d("wait", "/x/wait", Set(), Origin.Curated("t")), d("wait_", "/x/wait_", Set(), Origin.Curated("t"))))
    assert(dup.left.exists(_.contains("wait_")), dup)
    val Right(r) = Codegen.render(List(d("Foo", "/a/Foo", Set(), Origin.Curated("t")), d("foo", "/b/foo", Set(), Origin.Curated("t")))): @unchecked
    assert(r.source.contains("object Foo") && !r.source.contains("object foo"), r.source)
    assert(r.warnings.exists(w => w.contains("foo") && w.contains("case")), r.warnings)

  test("a command named _root_ does not shadow _root_; case clashes are found in any default locale"):
    assertEquals(Codegen.ident("_root_"), Right("_root__"))
    val saved = java.util.Locale.getDefault
    java.util.Locale.setDefault(java.util.Locale.forLanguageTag("tr"))
    try
      val Right(r) = Codegen.render(List(d("TITLE", "/a/TITLE", Set(), Origin.Curated("t")), d("title", "/b/title", Set(), Origin.Curated("t")))): @unchecked
      assert(r.warnings.exists(w => w.contains("title") && w.contains("case")), r.warnings)
    finally java.util.Locale.setDefault(saved)

  test("unrepresentable names and paths are skipped with a warning, not fatal"):
    val Right(r) = Codegen.render(List(d("a`b", "/x/a`b", Set(), Origin.Curated("t")), d("ok", "/x/o\nk", Set(), Origin.Curated("t")),
      d("echo", "/bin/echo", Set(), Origin.Curated("t")))): @unchecked
    assertEquals(r.warnings.size, 2, r.warnings)
    assert(r.source.contains("object echo"))

  // ---- which binary the generated code execs ----
  test("exec path: invoked (keeps argv[0]: gunzip, sh) unless a shim or wrapper was followed"):
    assertEquals(Codegen.execPath(Exe("gunzip", "/usr/bin/gunzip", "/usr/bin/gzip", ExeKind.MachO, List(Hop.Symlink("/usr/bin/gzip")))), "/usr/bin/gunzip")
    assertEquals(Codegen.execPath(Exe("sh", "/bin/sh", "/bin/bash", ExeKind.MachO, List(Hop.ShTrampoline("/bin/bash")))), "/bin/sh")
    assertEquals(Codegen.execPath(Exe("git", "/usr/bin/git", "/L/git", ExeKind.MachO, List(Hop.XcrunShim("/L/git")))), "/L/git")
    assertEquals(Codegen.execPath(Exe("7z", "/o/bin/7z", "/c/lib/7z", ExeKind.MachO,
      List(Hop.Symlink("/c/bin/7z"), Hop.ShellWrapper("/c/lib/7z")))), "/c/lib/7z")

  // ---- the generated commands behave like the hand-written fixture ----
  test("a command without its permission does not compile; the message names it and both ways to get it"):
    val r = compile("import zubr.*\ndef f(): Unit = cmd.rm(\"/tmp/x\")")
    assert(!r.ok)
    val msg = r.errors.mkString("\n")
    assert(msg.contains("cmd.rm requires FileWrite") && msg.contains("Caps.grant[FileWrite]") &&
      msg.contains("Agent.requestPermissions[FileWrite]"), msg)

  test("granted: compiles for scripts (cc) and for agents (safe mode, requestPermissions)"):
    assert(compile("import zubr.*\ndef f(): Unit = Caps.grant[FileWrite] { cmd.rm(\"/tmp/x\"); () }").ok)
    val agent = compile("import zubr.*\nobject Task:\n  def f(): Unit = Agent.requestPermissions[FileWrite](\"clean\") { cmd.rm(\"/tmp/x\"); () }",
      flags = CompileHarness.safe)
    assert(agent.ok, agent.errors)

  test("multi-permission message says which one is missing"):
    val r = compile("import zubr.*\ndef f(): Unit = Caps.grant[FileRead & FileWrite] { cmd.curl(\"x\"); () }")
    assert(r.errors.exists(_.contains("(NetAccess missing)")), r.errors)
    // also when the call is the block's result (failed with the old two-step Caps.grant)
    val r2 = compile("import zubr.*\ndef f(): Unit = Caps.grant[FileRead & FileWrite] { cmd.curl(\"x\") }")
    assert(r2.errors.exists(_.contains("(NetAccess missing)")), r2.errors)
    assert(!r2.errors.exists(_.contains("(FileRead missing)")), r2.errors)

  test("zero-permission commands need nothing; and the generated code really runs the binary"):
    assert(compile("import zubr.*\ndef f(): Unit = { cmd.echo(\"hi\"); () }").ok)
    val out = CompileHarness.run("import zubr.*\nobject Main:\n  def main(a: Array[String]): Unit = print(cmd.echo(\"from\", \"zubr\").stdout)",
      extra = List(golden))
    assertEquals(out, Right("from zubr\n"))

  test("generated commands check each permission at runtime (a widened FileRead grant cannot rm)"):
    val main =
      """import zubr.*
        |object Main:
        |  def main(a: Array[String]): Unit =
        |    val victim = java.nio.file.Files.createTempFile("victim", ".txt")
        |    def widened[T](f: Has[Unrestricted] ?=> T): T = Caps.grant[FileRead] {
        |      (summon[Has[FileRead]]: Has[Perm]) match { case h: Has[Unrestricted] => f(using h) } }
        |    val rm = try { widened(cmd.rm(victim.toString)); "ran" } catch case e: SecurityException => e.getMessage
        |    val canRun = try { widened(cmd.find(victim.toString).exec(cmd.rm).run()); "ran" } catch case e: SecurityException => e.getMessage
        |    val five = try { widened(cmd.five()); "ran" } catch case e: SecurityException => e.getMessage
        |    print(Seq(rm, canRun, five).map(_.contains("covers FileRead, not")).mkString(",") + " " + java.nio.file.Files.exists(victim))
        |""".stripMargin
    val five = d("five", "/usr/bin/true", Set(FileRead, FileWrite, NetAccess, ProcessControl, DesktopRead), Origin.Curated("t"))
    val lib = gen(Sample.golden :+ five)
    assertEquals(CompileHarness.run(main, extra = List(lib)), Right("true,true,true true"))

  test("pinned: every way a binary starts is checked against its hash (command, canRun, builder, raw)"):
    def sha(p: String) =
      java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
        .digest(java.nio.file.Files.readAllBytes(java.nio.file.Path.of(p).toRealPath())))
    val good  = Map("/bin/echo" -> sha("/bin/echo"), "/usr/bin/find" -> sha("/usr/bin/find"), "/bin/rm" -> sha("/bin/rm"))
    val wrong = "0" * 64
    val main =
      """import zubr.*
        |object Main:
        |  def t(f: => Any): String = try { f; "ran" } catch case e: SecurityException => "refused"
        |  def main(a: Array[String]): Unit =
        |    print(Seq(
        |      t(cmd.echo("x")),
        |      t(Caps.grant[Unrestricted] { cmd.find("/nonexistent-zubr").name("x").run() }),
        |      t(Caps.grant[Unrestricted] { cmd.find("/nonexistent-zubr").exec(cmd.rm).run() }),
        |      t(Caps.grant[Unrestricted] { cmd.find.raw("/nonexistent-zubr") })).mkString(","))
        |""".stripMargin
    def runWith(pins: Map[String, String]) =
      val lib = Codegen.render(Sample.golden, pins.get).fold(e => fail(e), _.source)
      CompileHarness.run(main, extra = List(lib))
    assertEquals(runWith(good), Right("ran,ran,ran,ran"))
    assertEquals(runWith(good + ("/bin/rm" -> wrong)), Right("ran,ran,refused,ran"))
    assertEquals(runWith(good + ("/usr/bin/find" -> wrong) + ("/bin/echo" -> wrong)), Right("refused,refused,refused,refused"))

  test("unpinned output is unchanged (no Pin.checked anywhere)"):
    assert(!golden.contains("Pin.checked"))

  test("more than 4 permissions: a missing one is refused at every position, all of them run"):
    val all = List("FileRead", "FileWrite", "NetAccess", "ProcessControl", "DesktopRead", "DesktopWrite")
    val calls = all.map { missing =>
      val granted = all.filterNot(_ == missing)
      s"""try { Caps.grant[${granted.mkString(" & ")}] { (summon[Has[${granted.head}]]: Has[Perm]) match { case h: Has[Unrestricted] =>
         |        given Has[Unrestricted] = h; cmd.six() } }; "ran" } catch case e: SecurityException => e.getMessage""".stripMargin
    }
    val main =
      s"""import zubr.*
         |object Main:
         |  def main(a: Array[String]): Unit =
         |    val missing = List(${calls.mkString(",\n      ")})
         |    val full = Caps.grant[${all.mkString(" & ")}] { cmd.six().exitCode }
         |    print(missing.mkString("|") + "|full=" + full)
         |""".stripMargin
    val six = d("six", "/usr/bin/true", Set(FileRead, FileWrite, NetAccess, ProcessControl, DesktopRead, DesktopWrite), Origin.Curated("t"))
    val out = CompileHarness.run(main, extra = List(gen(List(six))))
    assert(out.isRight, out)
    val parts = out.toOption.get.split('|').toList
    for (m, got) <- all.zip(parts) do assert(got.contains(s"not $m"), s"missing $m: $got")
    assertEquals(parts.last, "full=0")

  test("Unrestricted commands and xcrun shims: need Unrestricted; the shim's target is exec'd"):
    val denied = compile("import zubr.*\ndef f(): Unit = Caps.grant[FileRead & FileWrite & NetAccess] { cmd.git(\"status\"); () }")
    assert(!denied.ok)
    assert(denied.errors.exists(_.contains("cmd.git requires Unrestricted. Why: curated")), denied.errors)
    assert(compile("import zubr.*\ndef f(): Unit = Caps.grant[Unrestricted] { cmd.git(\"status\"); () }").ok)
    assert(golden.contains("\"/Library/Developer/CommandLineTools/usr/bin/git\""), "git should exec the resolved CLT binary")
    assert(golden.contains("on PATH as /usr/bin/git"), "doc should keep the PATH entry")

  test("Unrestricted messages carry the reason, with characters implicitNotFound would interpret removed"):
    val src = gen(List(d("cowsay", "/x/cowsay", Set(Unrestricted), Origin.Fallback("script (perl): ${oops} \"q\""))))
    assert(src.contains("Why: fallback: script (perl): {oops} \\\"q\\\"."), src)

  test("find gets the typed builder; raw flags need Unrestricted; CanRun lets builders take commands"):
    assert(compile("import zubr.*\ndef f(): Unit = Caps.grant[FileRead] { cmd.find(\".\").name(\"*.tmp\").run(); () }").ok)
    assert(!compile("import zubr.*\ndef f(): Unit = Caps.grant[FileRead] { cmd.find.raw(\".\", \"-delete\"); () }").ok)
    assert(compile("import zubr.*\ndef f(): Unit = Caps.grant[FileRead & FileWrite] { cmd.find(\".\").exec(cmd.rm).run(); () }").ok)
    assert(!compile("import zubr.*\ndef f(): Unit = Caps.grant[FileRead] { cmd.find(\".\").exec(cmd.rm).run(); () }").ok)

  test("sort, tar and zip get their typed builders from core; raw flags need Unrestricted"):
    val src = gen(List(
      d("sort", "/usr/bin/sort", Set(Unrestricted), Origin.Curated("t"), builder = Some("sort")),
      d("tar", "/usr/bin/tar", Set(Unrestricted), Origin.Curated("t"), builder = Some("tar")),
      d("zip", "/usr/bin/zip", Set(Unrestricted), Origin.Curated("t"), builder = Some("zip"))))
    def c(body: String) = compile(s"import zubr.*\ndef f(): Unit = $body", lib = src)
    assert(c("""Caps.grant[FileRead & FileWrite] { cmd.sort("f").numeric.run(); () }""").ok)
    assert(c("""Caps.grant[FileRead] { cmd.tar.list("t.tgz").gzip.run(); () }""").ok)
    assert(c("""Caps.grant[FileRead & FileWrite] { cmd.tar.create("t.tgz", "a").gzip.run(); cmd.tar.extract("t.tgz", "d").run(); () }""").ok)
    assert(c("""Caps.grant[FileRead & FileWrite] { cmd.zip("z.zip", "a").recursive.run(); () }""").ok)
    val tooLittle = c("""Caps.grant[FileRead] { cmd.sort("f").run() }""")
    assert(tooLittle.errors.exists(_.contains("(FileWrite missing)")), tooLittle.errors)
    for raw <- List("""cmd.sort.raw("--compress-program=sh", "f")""", """cmd.tar.raw("-xf", "t")""", """cmd.zip.raw("-T", "z")""") do
      val r = c(s"Caps.grant[FileRead & FileWrite] { $raw; () }")
      assert(r.errors.exists(_.contains("requires Unrestricted")), s"$raw: ${r.errors}")
    assert(c("""Caps.grant[Unrestricted] { cmd.tar.raw("-tf", "t"); () }""").ok)

  test("generated builders are usable from agent code in safe mode"):
    val src = gen(List(d("tar", "/usr/bin/tar", Set(Unrestricted), Origin.Curated("t"), builder = Some("tar"))))
    val r = compile("import zubr.*\ndef f(using Has[FileRead]): Int = cmd.tar.list(\"t.tar\").run().exitCode",
      lib = src, flags = zubr.testkit.CompileHarness.safe)
    assert(r.ok, r.errors)

  test("more than four permissions (possible via overrides) compile and are all required"):
    val five = Set(FileRead, FileWrite, NetAccess, ProcessControl, DesktopRead)
    val src  = gen(List(d("big", "/x/big", five, Origin.Override(Set(Unrestricted), "o.json"))))
    assert(compile("import zubr.*\ndef f(): Unit = Caps.grant[FileRead & FileWrite & NetAccess & ProcessControl & DesktopRead] { cmd.big(); () }", lib = src).ok)
    val r = compile("import zubr.*\ndef f(): Unit = Caps.grant[FileRead & FileWrite & NetAccess & ProcessControl] { cmd.big(); () }", lib = src)
    assert(r.errors.exists(_.contains("(DesktopRead missing)")), r.errors)

  test("hostile names and doc text: shadowing names, backticked names, comment terminators"):
    val defs = List("String", "Exec", "Has", "Result", "zubr", "scala", "java", "g++", "[", "wait", "python3.12",
        "apply", "canRun", "p1", "args", "raw", "cmd", "this", "target", "o", "ExecOptions", "Default", "Set").map(n =>
      d(n, s"/x/$n", Set(FileRead), Origin.Inferred(List("FileRead: a */ b /* c \"q\" \\ d"))))
    val src = gen(defs)
    val r = compile("import zubr.*\ndef f(): Unit = Caps.grant[FileRead] { cmd.String(); cmd.`g++`(\"-v\"); cmd.`[`(); cmd.wait_(); " +
      "cmd.`python3.12`(); cmd.apply(\"x\"); cmd.canRun(); cmd.p1(); cmd.cmd(); cmd.`this`(); cmd.target(); cmd.o(); " +
      "cmd.ExecOptions(); cmd.Default(); () }",
      lib = src)
    assert(r.ok, r.errors)

  // ---- what the sandbox needs, from codegen ----
  test("each command tells the sandbox its binary, permissions and fixed helpers (never the caller's grant)"):
    assert(golden.contains("""_root_.zubr.Exec.target("/bin/rm", "FileWrite")"""), golden)
    assert(golden.contains("""_root_.zubr.Exec.target("/usr/bin/curl", "FileRead", "FileWrite", "NetAccess")"""), golden)
    assert(golden.contains("""_root_.zubr.Exec.target("/usr/bin/diff", "FileRead").spawning("/usr/bin/pr")"""), golden)
    assert(golden.contains("""_root_.zubr.Exec.target("/usr/bin/which", "FileRead").withoutExecLimit"""), golden)
    assert(golden.contains("""_root_.zubr.Exec.run(_root_.zubr.Exec.target("/usr/bin/find", "Unrestricted"), args, o, p1, "Unrestricted")"""), golden)
    assertEquals("withoutExecLimit".r.findAllIn(golden).size, 1, "only which")

  test("no exec limit where it cannot hold: a non-Mach-O command (its interpreter runs too); not emitted for Unrestricted"):
    val script = d("tidy", "/x/tidy", Set(FileRead), Origin.Override(Set(Unrestricted), "o.json"), kind = ExeKind.Script("/bin/sh"))
    assert(gen(List(script)).contains("""Exec.target("/x/tidy", "FileRead").withoutExecLimit"""))
    val uScript = d("tidy", "/x/tidy", Set(Unrestricted), Origin.Fallback("script"), kind = ExeKind.Script("/bin/sh"))
    assert(!gen(List(uScript)).contains("withoutExecLimit"))
    val sh = d("shr", "/bin/sh", Set(FileRead), Origin.Override(Set(Unrestricted), "o.json"),
      via = List(Hop.ShTrampoline("/bin/bash")), resolved = "/bin/bash")
    assert(gen(List(sh)).contains("""Exec.target("/bin/sh", "FileRead").spawning("/bin/bash")"""), "sh execs the selected shell")

  test("end to end: generated which finds ls and diff -l runs pr, under the sandbox their permissions get"):
    assume(zubr.Exec.sandboxAvailable, "needs macOS sandbox-exec")
    val main =
      """import zubr.*
        |object Main:
        |  def main(a: Array[String]): Unit =
        |    val d = java.nio.file.Files.createTempDirectory("e2e")
        |    for (n, s) <- List("a" -> "x\n", "b" -> "y\n") do
        |      java.nio.file.Files.writeString(java.nio.file.Files.createDirectories(d.resolve(n)).resolve("f"), s)
        |    Caps.grant[FileRead] {
        |      print(cmd.which("ls").stdout)
        |      val diff = cmd.diff("-l", d.resolve("a").toString, d.resolve("b").toString)
        |      println(s"diff=${diff.exitCode} paged=${diff.stdout.contains("Page 1")} ${diff.stderr.trim}")
        |    }""".stripMargin
    // diff -l runs pr; without pr in the exec limit it fails ("diff: pr exited abnormally")
    assertEquals(CompileHarness.run(main, extra = List(golden)), Right("/bin/ls\ndiff=1 paged=true \n"))

  test("ExecOptions reach generated commands and raw builders (a given, or explicit after the evidence)"):
    val r = compile("""import zubr.*
      |def f(): Unit = Caps.grant[Unrestricted] {
      |  given ExecOptions = ExecOptions(timeoutMs = 5_000)
      |  cmd.echo("x"); cmd.rm("y"); cmd.find.raw("."); cmd.find(".").run()
      |  cmd.curl("-s")(using summon[Has[FileRead]], summon[Has[FileWrite]], summon[Has[NetAccess]], ExecOptions(stdin = Some("z")))
      |  ()
      |}""".stripMargin)
    assert(r.ok, r.errors)
    val out = CompileHarness.run(
      "import zubr.*\nobject Main:\n  def main(a: Array[String]): Unit =\n    try { cmd.echo(\"x\")(using ExecOptions(cwd = Some(\"/nonexistent-zubr\"))); print(\"ran\") }\n" +
        "    catch case e: IllegalArgumentException => print(e.getMessage.contains(\"cwd is not an existing directory\"))",
      extra = List(golden))
    assertEquals(out, Right("true"))

  // ---- golden + the real PATH ----
  test("golden: exact generated source for the sample set"):
    Golden.check("Commands.scala", golden)

  test("generated source for this Mac's real PATH compiles against core (macOS + CLT)"):
    val tools = DyldInfo.extractor()
    assume(System.getProperty("os.name").startsWith("Mac") && tools.isRight, "needs macOS + CLT")
    val defs = PathScan.entries(sys.env.getOrElse("PATH", "")).map(Infer(tools).define)
    val Right(r) = Codegen.render(defs): @unchecked
    val t0 = System.nanoTime()
    val c  = CompileHarness.compile(r.source, CompileHarness.cc)
    println(s"real PATH: ${defs.size} definitions, ${r.source.linesIterator.size} lines, warnings ${r.warnings.size}, " +
      s"compiled in ${(System.nanoTime() - t0) / 1_000_000} ms (${zubr.testkit.Engine.target.name})")
    assert(c.ok, c.errors.take(5).mkString("\n"))
