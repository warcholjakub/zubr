package zubr.builders

import zubr.*
import zubr.testkit.CompileHarness
import zubr.testkit.CompileHarness.{cc, safe}

/** Typed find, run against the MiniCmd fixture. */
class FindSuite extends munit.FunSuite:
  private val fixture = CompileHarness.resource("/fixtures/MiniCmd.scala")

  private def main(body: String, prelude: String = "") =
    s"""import zubr.*
       |$prelude
       |object Main:
       |  def main(args: Array[String]): Unit =
       |    val d = java.nio.file.Files.createTempDirectory("b10").toString
       |$body""".stripMargin

  private def okRun(name: String, body: String, expected: String, flags: List[String] = cc)(using munit.Location) =
    test(name):
      CompileHarness.run(main(body), flags, List(fixture)) match
        case Left(errs) => fail(s"did not compile: $errs")
        case Right(out) => assertEquals(out.trim, expected)

  private def failCompile(name: String, code: String, expected: String, flags: List[String] = cc)(using munit.Location) =
    test(name):
      val r = CompileHarness.compile(code, flags, List(fixture))
      assert(!r.ok, s"$name compiled")
      assert(r.errors.exists(_.contains(expected)), r.errors)

  // ---- runtime behaviour ----
  okRun("name + run with FileRead",
    """    java.io.File(d, "a.txt").createNewFile(); java.io.File(d, "b.log").createNewFile()
      |    Caps.grant[FileRead] {
      |      val r = cmd.find(d).name("*.txt").run()
      |      println(r.stdout.trim.split("/").last + " exit=" + r.exitCode)
      |    }""".stripMargin,
    "a.txt exit=0")

  okRun("delete with FileRead & FileWrite",
    """    java.io.File(d, "x.tmp").createNewFile()
      |    Caps.grant[FileRead & FileWrite] { cmd.find(d).name("*.tmp").delete.run() }
      |    println("x.tmp exists after: " + java.io.File(d, "x.tmp").exists)""".stripMargin,
    "x.tmp exists after: false")

  okRun("nested grants",
    """    java.io.File(d, "x.tmp").createNewFile()
      |    Caps.grant[FileRead] { Caps.grant[FileWrite] { cmd.find(d).name("*.tmp").delete.run() } }
      |    println("x.tmp exists after: " + java.io.File(d, "x.tmp").exists)""".stripMargin,
    "x.tmp exists after: false")

  okRun("exec(cmd.rm) deletes only matches",
    """    java.io.File(d, "y.tmp").createNewFile(); java.io.File(d, "keep.txt").createNewFile()
      |    Caps.grant[FileRead & FileWrite] { cmd.find(d).name("*.tmp").exec(cmd.rm).run() }
      |    println("y.tmp exists after: " + java.io.File(d, "y.tmp").exists + ", keep.txt: " + java.io.File(d, "keep.txt").exists)""".stripMargin,
    "y.tmp exists after: false, keep.txt: true")

  // A failed -exec fails find and still gates later actions per file. On the empty directory x.tmp rm fails and
  // -delete would succeed: `{} +` deleted it, `{} ;` kept it but exited 0; it must stay and find must fail.
  okRun(".exec(c).delete deletes only what c handled, and c's failure is find's failure",
    """    java.io.File(d, "x.tmp").mkdir(); java.io.File(d, "y.tmp").createNewFile()
      |    val r = Caps.grant[FileRead & FileWrite] { cmd.find(d).name("*.tmp").exec(cmd.rm).delete.run() }
      |    println("failed: " + (r.exitCode != 0) + ", x.tmp kept: " + java.io.File(d, "x.tmp").isDirectory +
      |      ", y.tmp gone: " + !java.io.File(d, "y.tmp").exists)""".stripMargin,
    "failed: true, x.tmp kept: true, y.tmp gone: true")

  okRun("exec: when the command fails (e.g. refused by a sandbox), find's result is a failure too",
    """    java.io.File(d, "a.tmp").createNewFile()
      |    java.io.File(d).setWritable(false) // rm cannot unlink in a read-only directory
      |    val r = Caps.grant[FileRead & FileWrite] { cmd.find(d).name("*.tmp").exec(cmd.rm).run() }
      |    java.io.File(d).setWritable(true)
      |    println("failed: " + (r.exitCode != 0) + ", a.tmp still there: " + java.io.File(d, "a.tmp").exists)""".stripMargin,
    "failed: true, a.tmp still there: true")

  okRun("Unrestricted implies all (incl. exec(cmd.curl))",
    """    java.io.File(d, "z.tmp").createNewFile()
      |    Caps.grant[Unrestricted] {
      |      cmd.find(d).name("*.tmp").exec(cmd.rm).run()
      |      val q = cmd.find(d).exec(cmd.curl) // only built, not run
      |    }
      |    println("z.tmp exists after: " + java.io.File(d, "z.tmp").exists)""".stripMargin,
    "z.tmp exists after: false")

  okRun("raw with Unrestricted",
    """    Caps.grant[Unrestricted] { println("raw exit=" + cmd.find.raw("/usr/bin", "-maxdepth", "0").exitCode) }""",
    "raw exit=0")

  okRun("plain user without cc",
    """    java.io.File(d, "y.tmp").createNewFile()
      |    Caps.grant[FileRead & FileWrite] { cmd.find(d).name("*.tmp").exec(cmd.rm).run() }
      |    println("y.tmp exists after: " + java.io.File(d, "y.tmp").exists)""".stripMargin,
    "y.tmp exists after: false", flags = Nil)

  okRun("without cc a leaked builder is revoked at runtime",
    """    val q = Caps.grant[FileWrite] { cmd.find(d).name("*.tmp").delete }
      |    try Caps.grant[FileRead] { q.run() } catch case e: IllegalStateException => println("revoked: " + e.getMessage)""".stripMargin,
    "revoked: zubr: permission used after its grant scope ended", flags = Nil)

  okRun("root that looks like a flag is rejected",
    """    try Caps.grant[FileRead] { cmd.find("-delete").run() }
      |    catch case e: IllegalArgumentException => println("rejected: " + e.getMessage)""".stripMargin,
    "rejected: requirement failed: find root must not start with '-'")

  test("roots that find parses as operators are rejected with a hint"):
    for r <- List("!", "(", ")") do
      val e = intercept[IllegalArgumentException](FindQuery.start("/usr/bin/find", r))
      assert(e.getMessage.contains("./"), e.getMessage)
    assertEquals(FindQuery.start("/usr/bin/find", "./(").argv, Vector("./("))

  // ---- step order must not change what find does ----
  test("argv: predicates always precede actions, whatever the call order"):
    Caps.grant[FileWrite] {
      val q1 = FindQuery.start("/usr/bin/find", "/d").name("*.tmp").delete
      val q2 = FindQuery.start("/usr/bin/find", "/d").delete.name("*.tmp")
      assertEquals(q1.argv, Vector("/d", "-name", "*.tmp", "-delete"))
      assertEquals(q2.argv, q1.argv)
    }

  // ---- more predicates, exec with arguments ----
  test("predicates: files/dirs/links, iname, path, depth, mtime become find's primaries, before the actions"):
    Caps.grant[FileWrite] {
      val q = FindQuery.start("/usr/bin/find", "/d").delete.files.iname("*.LOG").path("*/logs/*").maxDepth(2).minDepth(1).mtime("-7")
      assertEquals(q.argv, Vector("/d", "-type", "f", "-iname", "*.LOG", "-path", "*/logs/*", "-maxdepth", "2",
        "-mindepth", "1", "-mtime", "-7", "-delete"))
    }
    assertEquals(FindQuery.start("/usr/bin/find", "/d").dirs.links.argv, Vector("/d", "-type", "d", "-type", "l"))

  test("depths must be >= 0 and mtime in find's notation"):
    val q = FindQuery.start("/usr/bin/find", "/d")
    intercept[IllegalArgumentException](q.maxDepth(-1)); intercept[IllegalArgumentException](q.minDepth(-1))
    for good <- List("7", "-7", "+30", "-90m", "+1h30m", "2w") do q.mtime(good)
    for bad <- List("", "-", "+", "7x", "-7 days", "1h-30m", "-delete") do intercept[IllegalArgumentException](q.mtime(bad))

  private object fakeRm extends Command
  private object fakeWhich extends Command
  private val rmRun = CanRun.make[fakeRm.type](Exec.target("/bin/rm", "FileWrite").spawning("/bin/helper"), () => ())
  private val execTail = Vector(";", "-o", "(", "-exec", "/usr/bin/false", "{}", "+", "-false", ")", ")")

  test("exec(c, args*): the arguments go before the file; an argument containing {} places the file there instead"):
    val q = FindQuery.start("/usr/bin/find", "/d")
    assertEquals(q.exec(fakeRm, "-f")(using rmRun).argv, Vector("/d", "(", "-exec", "/bin/rm", "-f", "{}") ++ execTail)
    assertEquals(q.exec(fakeRm, "{}", "{}.bak")(using rmRun).argv, Vector("/d", "(", "-exec", "/bin/rm", "{}", "{}.bak") ++ execTail)

  test("exec(c, args*): an argument that would end -exec early is refused (starting with ';', or with '+' right after {})"):
    // find ends -exec at an argument starting with ';', or with '+' right after {}: the rest would be its expression
    for bad <- List(Seq(";"), Seq(";x"), Seq("-f", ";;"), Seq("{}", "+"), Seq("{}", "+x"), Seq("-f", "{}", "+y")) do
      val e = intercept[IllegalArgumentException](FindQuery.start("/usr/bin/find", "/d").exec(fakeRm, bad*)(using rmRun))
      assert(e.getMessage.contains(s"'${bad.last}'"), e.getMessage)
    // elsewhere ';' and '+' are ordinary arguments
    FindQuery.start("/usr/bin/find", "/d").exec(fakeRm, "x;", "a;b", "+x", "+", "{}x", "+z")(using rmRun)

  test("the sandbox sees the union: find's FileRead, .delete's FileWrite, each .exec command's permissions and binaries"):
    val q = FindQuery.start("/usr/bin/find", "/d")
    assertEquals(q.target, Exec.target("/usr/bin/find", "FileRead"))
    val e = q.exec(fakeRm)(using rmRun)
    assertEquals(e.target.perms, Set("FileRead", "FileWrite"))
    assertEquals(e.target.spawns, List("/bin/rm", "/bin/helper", "/usr/bin/false"))
    assert(e.target.execLimited)
    assertEquals(Caps.grant[FileWrite] { q.delete.target.perms }, Set("FileRead", "FileWrite"))
    val w = q.exec(fakeWhich)(using CanRun.make[fakeWhich.type](Exec.target("/usr/bin/which", "FileRead").withoutExecLimit, () => ()))
    assert(!w.target.execLimited, "a command without the exec limit lifts it for find too")

  okRun("predicates at run time: only regular files, by name ignoring case, not deeper than asked",
    """    java.io.File(d, "A.LOG").createNewFile(); java.io.File(d, "b.log").mkdir()
      |    java.io.File(d, "sub").mkdir(); java.io.File(d, "sub/c.log").createNewFile()
      |    val r = Caps.grant[FileRead] { cmd.find(d).files.iname("*.log").maxDepth(1).run() }
      |    println(r.stdout.linesIterator.map(_.split("/").last).toList.sorted.mkString(","))""".stripMargin,
    "A.LOG")

  okRun("exec with arguments at run time: the file goes where {} is",
    """    java.io.File(d, "x.txt").createNewFile()
      |    val r = Caps.grant[FileRead] { cmd.find(d).name("*.txt").exec(cmd.echo, "found:", "{}", "!").run() }
      |    println(r.stdout.trim.replace(d, "D"))""".stripMargin,
    "found: D/x.txt !")

  okRun("exec arguments that only look like terminators reach the command unchanged",
    """    java.io.File(d, "x.txt").createNewFile()
      |    val r = Caps.grant[FileRead] { cmd.find(d).name("*.txt").exec(cmd.echo, "x;", "+x", "{}", "-").run() }
      |    println(r.stdout.trim.replace(d, "D"))""".stripMargin,
    "x; +x D/x.txt -")

  test("safe: agent code can use the new steps and exec with arguments"):
    val r = CompileHarness.compile(
      """import zubr.*
        |object Task:
        |  def go(dir: String)(using Has[FileRead], Has[FileWrite]): Int =
        |    cmd.find(dir).files.iname("*.TMP").path("*/cache/*").maxDepth(3).minDepth(1).mtime("+7").exec(cmd.rm, "-f").run().exitCode""".stripMargin,
      safe, List(fixture))
    assert(r.ok, r.errors)

  okRun("delete then name deletes only matches",
    """    java.io.File(d, "x.tmp").createNewFile(); java.io.File(d, "keep.txt").createNewFile()
      |    Caps.grant[FileRead & FileWrite] { cmd.find(d).delete.name("*.tmp").run() }
      |    println("x.tmp: " + java.io.File(d, "x.tmp").exists + ", keep.txt: " + java.io.File(d, "keep.txt").exists)""".stripMargin,
    "x.tmp: false, keep.txt: true")

  okRun("exec then name runs the command only on matches",
    """    java.io.File(d, "x.tmp").createNewFile(); java.io.File(d, "keep.txt").createNewFile()
      |    Caps.grant[FileRead & FileWrite] { cmd.find(d).exec(cmd.rm).name("*.tmp").run() }
      |    println("x.tmp: " + java.io.File(d, "x.tmp").exists + ", keep.txt: " + java.io.File(d, "keep.txt").exists)""".stripMargin,
    "x.tmp: false, keep.txt: true")

  // ---- compile-time rejections ----
  failCompile("run without a grant", main("""    cmd.find(".").name("*.txt").run()"""),
    "cmd.find(...).run() requires FileRead. Scripts: Caps.grant[FileRead] { ... }. Agents: Agent.requestPermissions[FileRead]")

  failCompile("safe: agent missing FileWrite for .delete is told how to ask",
    """import zubr.*
      |object Task:
      |  def go(dir: String)(using Has[FileRead]): Int = cmd.find(dir).delete.run().exitCode""".stripMargin,
    "Agents: Agent.requestPermissions[FileWrite]", flags = safe)

  failCompile("safe: agent exec(cmd.rm) without FileWrite is rejected",
    """import zubr.*
      |object Task:
      |  def go(dir: String)(using Has[FileRead]): Int = cmd.find(dir).exec(cmd.rm).run().exitCode""".stripMargin,
    "cannot be passed here", flags = safe)

  failCompile("delete with only FileRead", main("""    Caps.grant[FileRead] { cmd.find(".").name("*.tmp").delete.run() }"""),
    "cmd.find(...).delete requires FileWrite")

  failCompile("exec(cmd.rm) with only FileRead", main("""    Caps.grant[FileRead] { cmd.find(".").name("*.tmp").exec(cmd.rm).run() }"""),
    "zubr.cmd.rm.type cannot be passed here: its required permissions are not granted in this scope")

  failCompile("exec(cmd.curl) missing NetAccess", main("""    Caps.grant[FileRead & FileWrite] { cmd.find(".").exec(cmd.curl).run() }"""),
    "zubr.cmd.curl.type cannot be passed here")

  failCompile("raw with only FileRead", main("""    Caps.grant[FileRead] { cmd.find.raw(".", "-delete") }"""),
    "cmd.find.raw(...) passes raw flags")

  failCompile("cc: leaking a delete builder",
    main("""    val q = Caps.grant[FileWrite] { cmd.find(".").name("*.tmp").delete }
           |    Caps.grant[FileRead] { q.run() }""".stripMargin),
    "outlives its scope")

  failCompile("cc: leaking an exec builder",
    main("""    val q = Caps.grant[FileWrite] { cmd.find(".").exec(cmd.rm) }
           |    Caps.grant[FileRead] { q.run() }""".stripMargin),
    "outlives its scope")

  failCompile("forging CanRun",
    main("""    val fake = new CanRun[cmd.rm.type] { }
           |    Caps.grant[FileRead] { cmd.find(".").exec(cmd.rm)(using fake).run() }""".stripMargin),
    "sealed")

  // ---- safe mode (agent code) ----
  test("agent code using the builder compiles in safe mode"):
    val r = CompileHarness.compile(
      """import zubr.*
        |object Task:
        |  def cleanup(dir: String)(using Has[FileRead], Has[FileWrite]): Int =
        |    cmd.find(dir).name("*.tmp").exec(cmd.rm).run().exitCode
        |  def cleanup2(dir: String)(using Has[FileRead], Has[FileWrite]): Int =
        |    cmd.find(dir).name("*.tmp").delete.run().exitCode""".stripMargin,
      safe, List(fixture))
    assert(r.ok, r.errors)

  failCompile("agent raw needs Unrestricted",
    """import zubr.*
      |object Task:
      |  def sneaky(dir: String)(using Has[FileRead], Has[FileWrite]): Int =
      |    cmd.find.raw(dir, "-exec", "/bin/sh", "-c", "id", ";").exitCode""".stripMargin,
    "cmd.find.raw(...) passes raw flags", flags = safe)
