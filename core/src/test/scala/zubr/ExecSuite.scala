package zubr

import java.nio.file.{Files, Path}
import scala.jdk.CollectionConverters.*
import zubr.testkit.CompileHarness

/** Exec's mechanics (environment, limits, working directory, options). Commands run as Unrestricted, so the sandbox
 *  adds no rules derived from permissions (those: DerivedSandboxSuite).
 */
class ExecSuite extends munit.FunSuite:
  /** @return a fresh temp directory */
  private def tmp(): Path = Files.createTempDirectory("zubr-exec")

  /** Runs `path` as an Unrestricted command (only the JVM's sandbox rules apply).
   *  @param path           the binary
   *  @param args           its arguments
   *  @param o              timeout, stdin, directory
   *  @param maxOutputBytes output limit
   *  @return its result
   */
  private def run(path: String, args: Seq[String], o: ExecOptions = ExecOptions.Default,
      maxOutputBytes: Long = Exec.DefaultMaxOutputBytes): Result =
    Exec.run(Exec.target(path, "Unrestricted"), args, o, maxOutputBytes)

  // ---- the host's working directory for commands ----
  test("commands run in the JVM's working directory unless the host installs one"):
    Exec.resetWorkingDirForTests()
    assertEquals(run("/bin/pwd", Nil).stdout.trim, Path.of("").toAbsolutePath.toRealPath().toString)

  test("installWorkingDir: commands then run there, so relative paths mean that directory"):
    Exec.resetWorkingDirForTests()
    val d = tmp().toRealPath()
    Files.writeString(d.resolve("here.txt"), "x")
    try
      Exec.installWorkingDir(d.toString)
      assertEquals(run("/bin/pwd", Nil).stdout.trim, d.toString)
      assertEquals(run("/bin/ls", Seq("here.txt")).exitCode, 0)
    finally Exec.resetWorkingDirForTests()

  test("installWorkingDir: once only, absolute, an existing directory"):
    Exec.resetWorkingDirForTests()
    val d = tmp()
    try
      for bad <- List("relative/dir", d.resolve("missing").toString, Files.createTempFile("f", "").toString, "") do
        intercept[IllegalArgumentException](Exec.installWorkingDir(bad))
      Exec.installWorkingDir(d.toString)
      val e = intercept[SecurityException](Exec.installWorkingDir(tmp().toString))
      assert(e.getMessage.contains("already installed"), e.getMessage)
    finally Exec.resetWorkingDirForTests()

  /** Polls until `f` holds a pid; returns it. */
  private def pidFrom(f: Path): Long =
    val deadline = System.currentTimeMillis() + 5000
    while !(Files.exists(f) && Files.readString(f).trim.nonEmpty) && System.currentTimeMillis() < deadline do Thread.sleep(20)
    Files.readString(f).trim.toLong

  /** True if `pid` is gone within 2 s. */
  private def diesSoon(pid: Long): Boolean =
    val deadline = System.currentTimeMillis() + 2000
    def alive = ProcessHandle.of(pid).map(_.isAlive).orElse(false)
    while alive && System.currentTimeMillis() < deadline do Thread.sleep(20)
    !alive

  test("runs by absolute path, captures stdout, stderr and exit code"):
    val r = run("/bin/sh", Seq("-c", "echo out; echo err 1>&2; exit 3"))
    assertEquals((r.exitCode, r.stdout.trim, r.stderr.trim), (3, "out", "err"))

  test("arguments are passed verbatim, no shell interpretation"):
    val r = run("/bin/echo", Seq("$HOME", "a b", "*"))
    assertEquals(r.stdout, "$HOME a b *\n")

  test("environment is scrubbed: only PATH, deliberately no HOME"):
    assertEquals(run("/usr/bin/env", Nil).stdout.trim, "PATH=/usr/bin:/bin")

  test("stdin is /dev/null"):
    assertEquals(run("/bin/cat", Nil, ExecOptions(timeoutMs = 5000)).stdout, "")

  test("large output on both streams does not deadlock"):
    val r = run("/bin/sh", Seq("-c", "i=0; while [ $i -lt 20000 ]; do echo line$i; echo err$i 1>&2; i=$((i+1)); done"),
      ExecOptions(timeoutMs = 20000))
    assertEquals((r.stdout.linesIterator.size, r.stderr.linesIterator.size), (20000, 20000))

  test("output that is not UTF-8 is decoded leniently; exit code is kept"):
    val r = run("/usr/bin/printf", Seq("\\377\\376ok"))
    assertEquals(r.exitCode, 0)
    assert(r.stdout.endsWith("ok"), r.stdout)

  test("timeout kills the process"):
    val f = tmp().resolve("pid")
    val e = intercept[RuntimeException](run("/bin/sh", Seq("-c", s"echo $$$$ > $f; exec /bin/sleep 30"), ExecOptions(timeoutMs = 500)))
    assert(e.getMessage.contains("timed out after 500ms"), e.getMessage)
    assert(diesSoon(pidFrom(f)), "child still running after timeout")

  test("timeout also kills descendants"):
    val f = tmp().resolve("pid")
    intercept[RuntimeException](run("/bin/sh", Seq("-c", s"/bin/sleep 31 & echo $$! > $f; wait"), ExecOptions(timeoutMs = 500)))
    assert(diesSoon(pidFrom(f)), "grandchild still running after timeout")

  test("interrupting the caller kills the process and keeps the interrupt"):
    val f = tmp().resolve("pid")
    @volatile var caught: Throwable = null
    val t = Thread(() =>
      try { run("/bin/sh", Seq("-c", s"echo $$$$ > $f; exec /bin/sleep 30")); () }
      catch case e: Throwable => caught = e
    )
    t.start()
    val pid = pidFrom(f)
    t.interrupt()
    t.join(5000)
    assert(caught.isInstanceOf[InterruptedException], String.valueOf(caught))
    assert(diesSoon(pid), "child still running after interrupt")

  test("output beyond the limit kills the process with a clear error"):
    val e = intercept[Exec.OutputLimitExceeded](run("/usr/bin/yes", Nil, maxOutputBytes = 1_000_000))
    assert(e.getMessage.contains("1000000"), e.getMessage)

  test("output beyond the limit is an error even if the process already exited (deterministic)"):
    for _ <- 1 to 5 do
      intercept[Exec.OutputLimitExceeded](run("/usr/bin/head", Seq("-c", "2000000", "/dev/zero"), maxOutputBytes = 1_000_000))

  test("an I/O error while polling still kills the child"):
    val f = tmp().resolve("pid")
    // The child deletes its own stdout file, so polling its size throws NoSuchFileException.
    val script = s"""echo $$$$ > $f; o=$$(/usr/sbin/lsof -p $$$$ -a -d 1 -Fn | /usr/bin/sed -n 's/^n//p'); /bin/rm "$$o"; exec /bin/sleep 30"""
    intercept[java.nio.file.NoSuchFileException](run("/bin/sh", Seq("-c", script), ExecOptions(timeoutMs = 10_000)))
    assert(diesSoon(pidFrom(f)), "child still running after an I/O error")

  test("evidence overloads check that the grant is still live"):
    val leaked = Caps.grant[FileRead] { summon[Has[FileRead]] }
    intercept[IllegalStateException](Exec.run(Exec.target("/usr/bin/true", "FileRead"), Nil, ExecOptions.Default, leaked, "FileRead"))
    Caps.grant[FileRead & NetAccess] {
      val t = Exec.target("/usr/bin/true", "FileRead", "NetAccess")
      assertEquals(Exec.run(t, Nil, ExecOptions.Default, summon[Has[FileRead]], "FileRead", summon[Has[NetAccess]], "NetAccess").exitCode, 0)
    }

  test("Exec.run is not accessible outside package zubr"):
    val r = CompileHarness.compile("import zubr.*\ndef f() = Exec.run(Exec.target(\"/bin/rm\"), Seq(\"x\"), ExecOptions.Default)")
    assert(!r.ok)
    assert(r.errors.exists(_.contains("can only be accessed from package zubr")), r.errors)

  // ---- ExecOptions ----

  /** zubr's stdin files in the JVM's temp dir. */
  private def stdinFiles(): Set[String] =
    val all = Files.list(Path.of(sys.props("java.io.tmpdir")))
    try all.iterator.asScala.map(_.getFileName.toString).filter(n => n.startsWith("zubr") && n.endsWith(".in")).toSet
    finally all.close()

  test("ExecOptions.stdin: the command reads the text (UTF-8) from a file only this user can read, deleted afterwards"):
    val before = stdinFiles()
    assertEquals(run("/bin/cat", Nil, ExecOptions(stdin = Some("zażółć\ngęślą\n"))).stdout, "zażółć\ngęślą\n")
    assertEquals(run("/usr/bin/sort", Nil, ExecOptions(stdin = Some("b\na\n"))).stdout, "a\nb\n")
    // the file's own mode, by its path: `stat -L /dev/fd/0` reports the descriptor's access mode instead (400)
    val mode = """p=$(/usr/sbin/lsof -p $$ -a -d 0 -Fn | /usr/bin/sed -n 's/^n//p'); /usr/bin/stat -f %Lp "$p""""
    assertEquals(run("/bin/sh", Seq("-c", mode), ExecOptions(stdin = Some("x"))).stdout.trim, "600")
    // deleted on the other paths too: timeout, output limit, a command that cannot start
    intercept[RuntimeException](run("/bin/sleep", Seq("5"), ExecOptions(timeoutMs = 300, stdin = Some("x"))))
    intercept[Exec.OutputLimitExceeded](run("/bin/cat", Nil, ExecOptions(stdin = Some("x" * 100)), maxOutputBytes = 10))
    Sandbox.resetForTests(); Sandbox.off() // without the sandbox, a missing binary fails to start in the JVM
    try intercept[java.io.IOException](run("/nonexistent/zubr-x", Nil, ExecOptions(stdin = Some("x"))))
    finally Sandbox.resetForTests()
    assertEquals(stdinFiles(), before)

  test("ExecOptions.cwd: relative to the working directory, absolute as given; a missing one runs nothing"):
    Exec.resetWorkingDirForTests()
    val d = tmp().toRealPath(); val sub = Files.createDirectories(d.resolve("sub"))
    try
      Exec.installWorkingDir(d.toString)
      assertEquals(run("/bin/pwd", Nil, ExecOptions(cwd = Some("sub"))).stdout.trim, sub.toString)
      assertEquals(run("/bin/pwd", Nil, ExecOptions(cwd = Some(sub.toString))).stdout.trim, sub.toString)
      val f = d.resolve("ran")
      val e = intercept[IllegalArgumentException](run("/usr/bin/touch", Seq(f.toString), ExecOptions(cwd = Some("missing"))))
      assert(e.getMessage.contains("'missing'"), e.getMessage)
      assert(!Files.exists(f), "nothing ran")
    finally Exec.resetWorkingDirForTests()

  test("ExecOptions: the timeout must be positive and a cwd non-empty; defaults are Exec's"):
    intercept[IllegalArgumentException](ExecOptions(timeoutMs = 0))
    intercept[IllegalArgumentException](ExecOptions(cwd = Some("")))
    assertEquals(ExecOptions.Default, ExecOptions(Exec.DefaultTimeoutMs, None, None))

  test("ExecOptions: Long.MaxValue as the timeout means no limit in practice, not an instant timeout"):
    for t <- List(Long.MaxValue, Long.MaxValue / 1000, 10_000_000_000_000L) do
      assertEquals(run("/bin/sh", Seq("-c", "echo ok"), ExecOptions(timeoutMs = t)).stdout, "ok\n", t.toString)

  test("ExecOptions reach generated commands and builders: a given in scope, or passed explicitly"):
    val fixture = CompileHarness.resource("/fixtures/MiniCmd.scala")
    val code =
      """import zubr.*
        |object Main:
        |  def main(args: Array[String]): Unit =
        |    val d = java.nio.file.Files.createTempDirectory("opts")
        |    java.nio.file.Files.writeString(d.resolve("rel.txt"), "relative\n")
        |    Caps.grant[FileRead & FileWrite] {
        |      print(cmd.cat()(using summon[Has[FileRead]], ExecOptions(stdin = Some("explicit\n"))).stdout)
        |      locally {
        |        given ExecOptions = ExecOptions(stdin = Some("b\na\n"), cwd = Some(d.toString))
        |        print(cmd.cat().stdout + cmd.cat("rel.txt").stdout + cmd.sort().run().stdout)
        |      }
        |      try { cmd.cat()(using summon[Has[FileRead]], ExecOptions(cwd = Some("/nonexistent-zubr"))); () }
        |      catch case e: IllegalArgumentException => println(e.getMessage.contains("cwd is not an existing directory"))
        |    }""".stripMargin
    CompileHarness.run(code, CompileHarness.cc, List(fixture)) match
      case Left(errs) => fail(s"did not compile: $errs")
      case Right(out) => assertEquals(out, "explicit\nb\na\nrelative\na\nb\ntrue\n")
