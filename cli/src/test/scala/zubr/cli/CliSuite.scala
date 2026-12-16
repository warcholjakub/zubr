package zubr.cli

import java.nio.file.{Files, Path}
import scala.concurrent.duration.*

/** `zubr gen` / `zubr run`. */
class CliSuite extends munit.FunSuite:
  override val munitTimeout = 20.minutes

  private val repo = Path.of(sys.props("zubr.repo"))
  private def tmp() = Files.createTempDirectory("cli")

  final class Captured(val ctx: Ctx, out: StringBuilder, err: StringBuilder):
    def stdout = out.toString
    def stderr = err.toString

  /** A context over `cwd` with PATH limited to /bin (small, real binaries) and a private definition cache. */
  private def ctx(cwd: Path, path: String = "/bin", euid: Long = 501, spawn: Ctx.Spawn = Ctx.captureSpawn): Captured =
    val out = StringBuilder()
    val err = StringBuilder()
    val c = Ctx(env = Map("PATH" -> path), cwd = cwd, euid = () => euid, out = s => out.append(s).append('\n'),
      err = s => err.append(s).append('\n'), spawn = spawn, cache = Some(cwd.resolve("defs-cache.json")),
      runRoot = Some(cwd.resolve("run-cache")))
    Captured(c, out, err)

  /** A script for `run` (it must exist; the fake scala-cli never compiles it). */
  private def script(d: Path, name: String = "s.scala"): Path = Files.writeString(d.resolve(name), "@main def s() = ()")

  /** The generated file handed to scala-cli. */
  private def genArg(seen: List[String]): Path = Path.of(seen.find(_.endsWith("Commands.scala")).getOrElse(fail(seen.toString)))

  /** An executable stand-in for scala-cli (never run: tests replace `spawn`). */
  private def fakeScalaCli(d: Path): Path =
    val bin = Files.createDirectories(d.resolve("fakebin"))
    val f = Files.writeString(bin.resolve("scala-cli"), "#!/bin/sh\nexit 99\n")
    f.toFile.setExecutable(true)
    bin

  // ---- gen ----
  test("gen writes Commands.scala and api-docs.md (default .zubr/ under the working directory)"):
    val d = tmp()
    val c = ctx(d)
    assertEquals(Main.exec(List("gen"), c.ctx), 0, c.stderr)
    val src = Files.readString(d.resolve(".zubr/Commands.scala"))
    assert(src.contains("object rm extends _root_.zubr.Command"), src.take(500))
    assert(src.contains("object echo extends _root_.zubr.Command"), src.take(500))
    assert(Files.readString(d.resolve(".zubr/api-docs.md")).contains("`cmd.rm`"))
    assert(c.stdout.contains("commands"), c.stdout)

  test("gen --out DIR"):
    val d = tmp()
    val c = ctx(d)
    assertEquals(Main.exec(List("gen", "--out", "gen-out"), c.ctx), 0, c.stderr)
    assert(Files.exists(d.resolve("gen-out/Commands.scala")))

  test("gen leaves unchanged output untouched (scala-cli would recompile 15k lines otherwise)"):
    val d = tmp()
    assertEquals(Main.exec(List("gen"), ctx(d).ctx), 0)
    val f = d.resolve(".zubr/Commands.scala")
    Files.setLastModifiedTime(f, java.nio.file.attribute.FileTime.fromMillis(1_000_000L))
    assertEquals(Main.exec(List("gen"), ctx(d).ctx), 0)
    assertEquals(Files.getLastModifiedTime(f).toMillis, 1_000_000L)

  test("gen --overrides: a lowering of a curated entry fails clearly and writes nothing"):
    val d = tmp()
    Files.writeString(d.resolve("ov.json"), """{ "overrides": { "rm": [] } }""")
    val c = ctx(d)
    assertNotEquals(Main.exec(List("gen", "--overrides", "ov.json"), c.ctx), 0)
    assert(c.stderr.contains("would lower curated 'rm'"), c.stderr)
    assert(!Files.exists(d.resolve(".zubr/Commands.scala")))

  test("gen --overrides: a raise is applied; a missing file is an error; .zubr/overrides.json is used by default"):
    val d = tmp()
    Files.writeString(d.resolve("ov.json"), """{ "overrides": { "echo": ["NetAccess"] } }""")
    assertEquals(Main.exec(List("gen", "--overrides", "ov.json"), ctx(d).ctx), 0)
    assert(Files.readString(d.resolve(".zubr/Commands.scala")).contains("cmd.echo requires NetAccess"))
    val c = ctx(d)
    assertNotEquals(Main.exec(List("gen", "--overrides", "nope.json"), c.ctx), 0)
    assert(c.stderr.contains("nope.json"), c.stderr)
    val d2 = tmp()
    Files.createDirectories(d2.resolve(".zubr"))
    Files.writeString(d2.resolve(".zubr/overrides.json"), """{ "overrides": { "echo": ["NetAccess"] } }""")
    assertEquals(Main.exec(List("gen"), ctx(d2).ctx), 0)
    assert(Files.readString(d2.resolve(".zubr/Commands.scala")).contains("cmd.echo requires NetAccess"))

  test("malformed overrides: exit code != 0 with the parser's message"):
    val d = tmp()
    Files.writeString(d.resolve("ov.json"), "{ nope")
    val c = ctx(d)
    assertNotEquals(Main.exec(List("gen", "--overrides", "ov.json"), c.ctx), 0)
    assert(c.stderr.contains("not valid JSON"), c.stderr)

  test("refuses to run as root, before scanning anything"):
    val d = tmp()
    val c = ctx(d, euid = 0)
    assertNotEquals(Main.exec(List("gen"), c.ctx), 0)
    assert(c.stderr.contains("refuses to run as root"), c.stderr)
    assert(!Files.exists(d.resolve(".zubr")))

  test("usage errors"):
    for args <- List(Nil, List("frobnicate"), List("gen", "--out"), List("gen", "--bogus"), List("run")) do
      val c = ctx(tmp())
      assertEquals(Main.exec(args, c.ctx), 2, args.toString)
      assert(c.stderr.contains("usage"), s"$args: ${c.stderr}")

  // ---- run ----
  test("run: gen, then scala-cli with core's Scala version, capture checking, core on the class path"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    script(d)
    var seen: List[String] = Nil
    val c = ctx(d, path = s"/bin:$bin", spawn = (cmd, _, _) => { seen = cmd; 7 })
    assertEquals(Main.exec(List("run", "s.scala", "--", "a", "--b"), c.ctx), 7, c.stderr) // scala-cli's exit code
    val gen = genArg(seen).toString
    assert(Files.exists(Path.of(gen)))
    val i = seen.indexOf("--jar")
    assert(i > 0 && Files.exists(Path.of(seen(i + 1))), seen)
    assertEquals(seen.take(2), List(bin.resolve("scala-cli").toString, "run"))
    assert(seen.containsSlice(List("--scala", "3.9.0")), seen)
    assert(seen.containsSlice(List("-O", "-language:experimental.captureChecking")), seen)
    assert(seen.containsSlice(List("s.scala", gen, "--", "a", "--b")), seen)
    assert(!seen.exists(_.startsWith("zubr.sandbox")), "no sandbox properties: the library default applies")

  test("run --no-sandbox / --allow-write DIR (repeatable, relative to the cwd) become the script's properties"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    script(d)
    val a = Files.createDirectories(d.resolve("a")); val b = Files.createDirectories(d.resolve("b"))
    var seen: List[String] = Nil
    val c = ctx(d, path = s"/bin:$bin", spawn = (cmd, _, _) => { seen = cmd; 0 })
    assertEquals(Main.exec(List("run", "--allow-write", "a", "--allow-write", b.toString, "s.scala"), c.ctx), 0, c.stderr)
    assert(seen.containsSlice(List("--java-prop", s"zubr.sandbox.allowWrite=$a:$b")), seen)
    assert(seen.indexOf("--java-prop") < seen.indexOf("s.scala"), "scala-cli options before the inputs")
    assertEquals(Main.exec(List("run", "--no-sandbox", "s.scala"), c.ctx), 0, c.stderr)
    assert(seen.containsSlice(List("--java-prop", "zubr.sandbox=off")), seen)
    assertEquals(Main.exec(List("run", "--allow-read", ".ssh", "--allow-read", "~/.config/gh", "s.scala"), c.ctx), 0, c.stderr)
    assert(seen.containsSlice(List("--java-prop", "zubr.sandbox.allowRead=.ssh:~/.config/gh")), seen)
    // the shell expands an unquoted ~/.config/gh; the expanded form means the same secret
    val home = sys.props("user.home")
    assertEquals(Main.exec(List("run", "--allow-read", s"$home/.config/gh", "s.scala"), c.ctx), 0, c.stderr)
    assert(seen.containsSlice(List("--java-prop", "zubr.sandbox.allowRead=~/.config/gh")), seen)
    // a dir inside a secret stays unwritable: say so instead of silently accepting it
    Files.createDirectories(d.resolve(".ssh"))
    assertEquals(Main.exec(List("run", "--allow-write", ".ssh", "s.scala"), c.ctx), 0, c.stderr)
    assert(c.stderr.contains("warning: --allow-write: '.ssh' is inside a default secret"), c.stderr)
    assert(Main.usage.contains("[--allow-read NAME]..."), Main.usage)
    // quotes and backslashes in a dir are fine: dirs reach the sandbox as -D values
    val q = Files.createDirectories(d.resolve("say \"hi\" \\ x"))
    assertEquals(Main.exec(List("run", "--allow-write", q.toString, "s.scala"), c.ctx), 0, c.stderr)
    assert(seen.containsSlice(List("--java-prop", s"zubr.sandbox.allowWrite=$q")), seen)

  test("--allow-write / --no-sandbox: misuse is a clear error before anything runs"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    script(d)
    val c = ctx(d, path = s"/bin:$bin", spawn = (_, _, _) => fail("spawned"))
    assertEquals(Main.exec(List("run", "--allow-write", "missing", "s.scala"), c.ctx), 1)
    assert(c.stderr.contains("--allow-write: not a directory: missing"), c.stderr)
    assertEquals(Main.exec(List("run", "--allow-write", "/", "s.scala"), c.ctx), 1)
    assert(c.stderr.contains("--allow-write: '/' would allow writing anywhere"), c.stderr)
    assertEquals(Main.exec(List("run", "--allow-read", ".shh", "s.scala"), c.ctx), 1)
    assert(c.stderr.contains("--allow-read: '.shh' is not one of the default secrets"), c.stderr)
    // dirs the ':'-separated property or the sandbox cannot carry
    for bad <- List("a:b", "say\u0007hi") do
      Files.createDirectories(d.resolve(bad))
      assertEquals(Main.exec(List("run", "--allow-write", bad, "s.scala"), c.ctx), 1, bad)
      assert(c.stderr.contains(s"--allow-write: '$bad'") && c.stderr.contains("cannot"), c.stderr)
    assert(c.stderr.contains("its path contains a control character"), s"the reason, not the old profile text: ${c.stderr}")
    for args <- List(List("run", "--no-sandbox", "--allow-write", ".", "s.scala"), List("gen", "--no-sandbox"),
        List("gen", "--allow-write", "."), List("run", "--allow-write"), List("run", "--no-sandbox", "--allow-read", ".ssh", "s.scala"),
        List("gen", "--allow-read", ".ssh"), List("run", "--allow-read")) do
      assertEquals(Main.exec(args, c.ctx), 2, args.toString)

  test("run: without scala-cli on PATH, a clear error and no generation"):
    val d = tmp()
    script(d)
    val c = ctx(d, spawn = (_, _, _) => fail("spawned"))
    assertEquals(Main.exec(List("run", "s.scala"), c.ctx), 1)
    assert(c.stderr.contains("scala-cli not found on PATH"), c.stderr)
    assert(!Files.exists(d.resolve(".zubr")) && !Files.exists(d.resolve("run-cache")))

  test("run: a missing script is an error before anything is generated or started"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    val c = ctx(d, path = s"/bin:$bin", spawn = (_, _, _) => fail("spawned"))
    assertEquals(Main.exec(List("run", "nope.scala", "--", "x"), c.ctx), 1)
    assert(c.stderr.contains("zubr run: script not found: nope.scala"), c.stderr)
    assert(!Files.exists(d.resolve("run-cache")) && !Files.exists(d.resolve(".zubr")) && !Files.exists(d.resolve("defs-cache.json")))

  test("run: writes nothing to the working directory; one cache dir per script, reused"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    script(d, "a.scala"); script(d, "b.scala")
    var seen: List[String] = Nil
    val c = ctx(d, path = s"/bin:$bin", spawn = (cmd, _, _) => { seen = cmd; 0 })
    def gen(s: String) = { assertEquals(Main.exec(List("run", "--only", "rm", s), c.ctx), 0, c.stderr); genArg(seen) }
    val a1 = gen("a.scala"); val a2 = gen("a.scala"); val b = gen("b.scala")
    assertEquals(a1, a2)
    assertNotEquals(a1.getParent, b.getParent)
    assert(a1.startsWith(d.resolve("run-cache")), a1)
    assert(!Files.exists(d.resolve(".zubr")), "nothing in cwd")

  test("run: ./.zubr/overrides.json still applies; --out still picks the directory"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    script(d)
    Files.createDirectories(d.resolve(".zubr"))
    Files.writeString(d.resolve(".zubr/overrides.json"), """{ "overrides": { "cat": ["FileRead", "NetAccess"] } }""")
    var seen: List[String] = Nil
    val c = ctx(d, path = s"/bin:$bin", spawn = (cmd, _, _) => { seen = cmd; 0 })
    assertEquals(Main.exec(List("run", "--only", "cat", "s.scala"), c.ctx), 0, c.stderr)
    assert(Files.readString(genArg(seen)).contains("Has[_root_.zubr.NetAccess]"))
    assertEquals(Main.exec(List("run", "--out", "mine", "--only", "cat", "s.scala"), c.ctx), 0, c.stderr)
    assertEquals(genArg(seen), d.resolve("mine/Commands.scala"))

  test("gen: skipped PATH entries (missing dirs, duplicates) are listed only with --verbose"):
    val path = "/nonexistent-zubr-dir:/bin:/bin"
    val c = ctx(tmp(), path = path)
    assertEquals(Main.exec(List("gen", "--only", "rm"), c.ctx), 0, c.stderr)
    assert(!c.stderr.contains("PATH entry"), c.stderr)
    val v = ctx(tmp(), path = path)
    assertEquals(Main.exec(List("gen", "--verbose", "--only", "rm"), v.ctx), 0, v.stderr)
    assert(v.stderr.contains("'/nonexistent-zubr-dir' ignored: not a directory") && v.stderr.contains("duplicate of /bin"), v.stderr)

  test("run: gen failure stops before scala-cli"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    script(d)
    Files.writeString(d.resolve("ov.json"), """{ "overrides": { "rm": [] } }""")
    var called = false
    val c = ctx(d, path = s"/bin:$bin", spawn = (_, _, _) => { called = true; 0 })
    assertNotEquals(Main.exec(List("run", "--overrides", "ov.json", "s.scala"), c.ctx), 0)
    assert(!called)

  // ---- --only: a small file with just the commands a project uses ----
  test("gen --only: just the named commands (repeatable, comma-separated); docs agree"):
    val d = tmp()
    val c = ctx(d)
    assertEquals(Main.exec(List("gen", "--only", "rm,cat", "--only", "ls"), c.ctx), 0, c.stderr)
    val src = Files.readString(d.resolve(".zubr/Commands.scala"))
    val objs = "object (\\S+) extends".r.findAllMatchIn(src).map(_.group(1)).toList.sorted
    assertEquals(objs, List("cat", "ls", "rm"))
    assert(src.linesIterator.size < 80, s"${src.linesIterator.size} lines")
    val docs = Files.readString(d.resolve(".zubr/api-docs.md"))
    assert(docs.contains("3 commands from PATH") && !docs.contains("`cmd.echo`"), docs.take(400))
    assert(c.stdout.contains("3 commands"), c.stdout)

  test("gen --only: a name not on PATH is an error naming it; nothing is written"):
    val d = tmp()
    val c = ctx(d)
    assertEquals(Main.exec(List("gen", "--only", "rm,nosuchcmd,alsomissing"), c.ctx), 1)
    assert(c.stderr.contains("not on PATH: alsomissing, nosuchcmd"), c.stderr)
    assert(!Files.exists(d.resolve(".zubr/Commands.scala")))

  test("gen --only: overrides for commands left out are not reported as unused; for selected ones they apply"):
    val d = tmp()
    Files.createDirectories(d.resolve(".zubr"))
    Files.writeString(d.resolve(".zubr/overrides.json"), """{ "overrides": { "ls": ["Unrestricted"], "cat": ["FileRead", "NetAccess"] } }""")
    val c = ctx(d)
    assertEquals(Main.exec(List("gen", "--only", "cat"), c.ctx), 0, c.stderr)
    assert(!c.stderr.contains("matches no command"), c.stderr)
    assert(Files.readString(d.resolve(".zubr/Commands.scala")).contains("Has[_root_.zubr.NetAccess]"))

  test("gen --only: empty selection is a usage error"):
    for args <- List(List("gen", "--only", ""), List("gen", "--only", ",")) do
      val c = ctx(tmp())
      assertEquals(Main.exec(args, c.ctx), 2, args.toString)
      assert(c.stderr.contains("--only needs at least one command name"), c.stderr)

  // ---- gen and run edge cases ----

  /** A PATH dir with shell-script "binaries" (a copied platform binary would be SIGKILLed). */
  private def binDir(d: Path, names: String*): Path =
    val b = Files.createDirectories(d.resolve("pbin"))
    for n <- names do
      val f = Files.writeString(b.resolve(n), "#!/bin/sh\nexit 0\n"); f.toFile.setExecutable(true)
    b

  test("gen --pin pins what it can read and lists the unreadable binaries (stock PATH has /usr/bin/sudo)"):
    val d = tmp()
    val b = binDir(d, "noread")
    b.resolve("noread").toFile.setReadable(false, false)
    try
      val c = ctx(d, path = s"$b:/bin")
      assertEquals(Main.exec(List("gen", "--pin", "--only", "noread,rm"), c.ctx), 0, c.stderr)
      assert(c.stderr.contains("not pinned (binary not readable): noread"), c.stderr)
      val src = Files.readString(d.resolve(".zubr/Commands.scala"))
      assert(src.contains("Pin.checked(\"/bin/rm\"") && !src.contains(s"Pin.checked(\"$b/noread\""), src)
    finally b.resolve("noread").toFile.setReadable(true, false)

  test("a definition cache that cannot be saved is a warning, not a crash"):
    val d = tmp()
    val ro = Files.createDirectories(d.resolve("ro"))
    ro.toFile.setWritable(false, false)
    try
      val c = ctx(d)
      val err = StringBuilder()
      val cc = c.ctx.copy(cache = Some(ro.resolve("sub/defs.json")), err = s => err.append(s).append('\n'))
      assertEquals(Main.exec(List("gen", "--only", "rm"), cc), 0, err.toString)
      assert(err.toString.contains("cannot save the definition cache"), err.toString)
      assert(Files.exists(d.resolve(".zubr/Commands.scala")))
    finally ro.toFile.setWritable(true, false)

  test("the reported count is what was generated; --only of a command that cannot be generated is an error"):
    val d = tmp()
    val b = binDir(d, "ok1", "ab c")
    val c = ctx(d, path = b.toString)
    assertEquals(Main.exec(List("gen"), c.ctx), 0, c.stderr)
    assert(c.stdout.contains("zubr gen: 1 commands"), c.stdout)
    val o = ctx(d, path = b.toString)
    assertEquals(Main.exec(List("gen", "--only", "ab c", "--out", "o2"), o.ctx), 1, o.stderr)
    assert(o.stderr.contains("cannot be generated: ab c"), o.stderr)

  test("--only still reports an unused override keyed by a path of a selected command"):
    val d = tmp()
    Files.createDirectories(d.resolve(".zubr"))
    Files.writeString(d.resolve(".zubr/overrides.json"), """{ "overrides": { "/wrong/dir/cat": ["NetAccess"] } }""")
    val c = ctx(d)
    assertEquals(Main.exec(List("gen", "--only", "cat"), c.ctx), 0, c.stderr)
    assert(c.stderr.contains("override '/wrong/dir/cat' matches no command"), c.stderr)

  test("run accepts a directory (a scala-cli project), not just a file"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    Files.createDirectories(d.resolve("proj")); script(d.resolve("proj"))
    var seen: List[String] = Nil
    val c = ctx(d, path = s"/bin:$bin", spawn = (cmd, _, _) => { seen = cmd; 0 })
    assertEquals(Main.exec(List("run", "--only", "rm", "proj"), c.ctx), 0, c.stderr)
    assert(seen.contains("proj"), seen.toString)

  test("without an injected root, run's output goes under the user's cache, never the working directory"):
    val root = Main.defaultRunRoot
    assertEquals(root, Path.of(sys.props("user.home"), "Library/Caches/zubr/run"))
    assert(!root.startsWith(Path.of("").toAbsolutePath), root.toString)

  test("--help and -h print usage and exit 0"):
    for a <- List("--help", "-h", "help") do
      val c = ctx(tmp())
      assertEquals(Main.exec(List(a), c.ctx), 0, a)
      assert(c.stdout.contains("usage: zubr gen"), c.stdout)

  test("scala-cli's workspace (.scala-build, .bsp) is the run directory, not the script's"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    script(d)
    var seen: List[String] = Nil
    val c = ctx(d, path = s"/bin:$bin", spawn = (cmd, _, _) => { seen = cmd; 0 })
    assertEquals(Main.exec(List("run", "--only", "rm", "s.scala"), c.ctx), 0, c.stderr)
    val i = seen.indexOf("--workspace")
    assert(i > 0 && Path.of(seen(i + 1)) == genArg(seen).getParent, seen.toString)

  test("run --only: the generated file scala-cli gets has just those commands"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    script(d)
    var seen: List[String] = Nil
    val c = ctx(d, path = s"/bin:$bin", spawn = (cmd, _, _) => { seen = cmd; 0 })
    assertEquals(Main.exec(List("run", "--only", "rm", "s.scala"), c.ctx), 0, c.stderr)
    assert(!Files.readString(genArg(seen)).contains("object cat"))

  test("gen --pin: each command carries the sha256 of the binary it runs; without --pin there is none"):
    val real = Path.of("/bin/rm").toRealPath()
    val sha = java.util.HexFormat.of().formatHex(
      java.security.MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(real)))
    val d = tmp()
    val c = ctx(d)
    assertEquals(Main.exec(List("gen", "--pin", "--only", "rm"), c.ctx), 0, c.stderr)
    val src = Files.readString(d.resolve(".zubr/Commands.scala"))
    assert(src.contains(s"""Pin.checked("/bin/rm", "$sha")"""), src)
    assert(c.stdout.contains("pinned"), c.stdout)
    val c2 = ctx(d)
    assertEquals(Main.exec(List("gen", "--only", "rm"), c2.ctx), 0, c2.stderr)
    assert(!Files.readString(d.resolve(".zubr/Commands.scala")).contains("Pin.checked"))

  // ---- bad setups and arguments ----
  test("run: a directory named scala-cli on PATH is skipped for a real one later on PATH"):
    val d = tmp()
    Files.createDirectories(d.resolve("bogus/scala-cli"))
    val bin = fakeScalaCli(d)
    script(d)
    var seen: List[String] = Nil
    val c = ctx(d, path = s"${d.resolve("bogus")}:/bin:$bin", spawn = (cmd, _, _) => { seen = cmd; 0 })
    assertEquals(Main.exec(List("run", "s.scala"), c.ctx), 0, c.stderr)
    assertEquals(seen.head, bin.resolve("scala-cli").toString)

  test("run: scala-cli that cannot be started is exit code 1 with a message, not a stack trace"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    script(d)
    val c = ctx(d, path = s"/bin:$bin", spawn = (_, _, _) => throw java.io.IOException("Cannot run program: error=13"))
    assertEquals(Main.exec(List("run", "s.scala"), c.ctx), 1)
    assert(c.stderr.contains("could not start") && c.stderr.contains("error=13"), c.stderr)

  test("gen: --out naming an existing file, or an unreadable old output, is exit code 1 with a message"):
    val d = tmp()
    Files.writeString(d.resolve("taken"), "x")
    val c1 = ctx(d)
    assertEquals(Main.exec(List("gen", "--out", "taken"), c1.ctx), 1)
    assert(c1.stderr.contains("taken"), c1.stderr)
    val out = Files.createDirectories(d.resolve(".zubr"))
    Files.write(out.resolve("Commands.scala"), Array[Byte](0xc3.toByte, 0x28)) // invalid UTF-8
    val c2 = ctx(d)
    assertEquals(Main.exec(List("gen"), c2.ctx), 0, c2.stderr)
    assert(Files.readString(out.resolve("Commands.scala")).contains("object rm"), "replaced")

  test("run: the script comes before --, and must not look like an option"):
    for (args, msg) <- List(
        List("run", "--", "s.scala") -> "missing SCRIPT.scala before --",
        List("run", "-x.scala")      -> "write ./-x.scala") do
      val c = ctx(tmp(), spawn = (_, _, _) => fail("spawned"))
      assertEquals(Main.exec(args, c.ctx), 2, args.toString)
      assert(c.stderr.contains(msg), s"$args: ${c.stderr}")

  // ---- the commands jar ----

  /** A stand-in for `scala-cli package`: records the command, prints `output`, writes a jar where `-o` says unless
   *  it fails with `code`.
   *  @param calls  where each command it is given goes
   *  @param code   its exit code
   *  @param output a line it prints
   *  @return the stand-in
   */
  private def fakePackage(calls: collection.mutable.ListBuffer[List[String]], code: Int = 0, output: String = ""): Ctx.Spawn =
    (cmd, _, sink) =>
      calls += cmd
      if output.nonEmpty then sink(output)
      if code == 0 then Files.writeString(Path.of(cmd(cmd.indexOf("-o") + 1)), "jar")
      code

  /** The commands jar a run command uses (the last `--jar`: core's comes first).
   *  @param cmd a scala-cli command
   *  @return the jar
   */
  private def jarOf(cmd: List[String]): Path = Path.of(cmd(cmd.lastIndexOf("--jar") + 1))

  /** @param d a directory
   *  @return the names of the files in it
   */
  private def names(d: Path): Set[String] =
    val all = Files.list(d)
    try all.toArray.map(_.toString.split('/').last).toSet finally all.close()

  /** A stand-in for a [[Ctx.Spawn]] that remembers the last command and directory it was given, and exits 0. */
  private final class Recorder:
    private val last = java.util.concurrent.atomic.AtomicReference[(List[String], Option[Path])]((Nil, None))

    /** @return the stand-in */
    def spawn: Ctx.Spawn = (cmd, dir, _) => { last.set((cmd, Some(dir))); 0 }

    /** @return the last command */
    def seen: List[String] = last.get._1

    /** @return the directory the last command ran in */
    def dir: Option[Path] = last.get._2

  test("run: the commands are compiled once into a jar; scripts with the same commands share it, others get their own"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    script(d, "a.scala"); script(d, "b.scala")
    val calls = collection.mutable.ListBuffer.empty[List[String]]
    val rec = Recorder()
    val c = ctx(d, path = s"/bin:$bin", spawn = rec.spawn)
    val cc = c.ctx.copy(capture = fakePackage(calls))
    def run(s: String, only: String) = { assertEquals(Main.exec(List("run", "--only", only, s), cc), 0, c.stderr); rec.seen }
    val a = run("a.scala", "rm"); val b = run("b.scala", "rm")
    assertEquals(calls.size, 1, "built once")
    assertEquals(jarOf(a), jarOf(b))
    assert(jarOf(a).startsWith(d.resolve("run-cache/jars")) && Files.isRegularFile(jarOf(a)), jarOf(a).toString)
    assert(!a.exists(_.endsWith("Commands.scala")), s"not compiled again with the script: $a")
    assert(a.containsSlice(List("a.scala")) && a.indexOf("--jar") < a.indexOf("a.scala"), "options before the inputs")
    val other = run("a.scala", "cat")
    assertEquals(calls.size, 2, "other commands: another jar")
    assertNotEquals(jarOf(other), jarOf(a))
    assertEquals(c.stderr.linesIterator.count(_.contains("compiling the commands once")), 2, c.stderr)

  test("run --out DIR: the jar goes to DIR/jars, run's cache stays untouched"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    script(d)
    val calls = collection.mutable.ListBuffer.empty[List[String]]
    val rec = Recorder()
    val c = ctx(d, path = s"/bin:$bin", spawn = rec.spawn)
    val cc = c.ctx.copy(capture = fakePackage(calls))
    assertEquals(Main.exec(List("run", "--out", "mine", "--only", "rm", "s.scala"), cc), 0, c.stderr)
    assert(jarOf(rec.seen).startsWith(d.resolve("mine/jars")), jarOf(rec.seen).toString)
    assert(!Files.exists(d.resolve("run-cache")), "nothing in run's cache")

  test("run: the jar is built by scala-cli package --library with the run's compile options, in the run dir, moved into place"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    script(d)
    val calls = collection.mutable.ListBuffer.empty[List[String]]
    val rec = Recorder(); val built = Recorder()
    val c = ctx(d, path = s"/bin:$bin", spawn = rec.spawn)
    val cc = c.ctx.copy(capture = (cmd, dir, sink) => { built.spawn(cmd, dir, sink); fakePackage(calls)(cmd, dir, sink) },
      scalaCliExtra = List("--server=false"))
    assertEquals(Main.exec(List("run", "--only", "rm", "s.scala"), cc), 0, c.stderr)
    val seen = rec.seen
    val p = calls.head
    val runDir = Path.of(seen(seen.indexOf("--workspace") + 1))
    assertEquals(p.take(5), List(bin.resolve("scala-cli").toString, "--power", "package", "--library",
      runDir.resolve("Commands.scala").toString))
    val compileOpts = seen.slice(seen.indexOf("--scala"), seen.lastIndexOf("--jar")) // --scala … core's --jar
    assert(compileOpts.contains("-language:experimental.captureChecking") && p.containsSlice(compileOpts), s"$p\n$seen")
    assert(p.containsSlice(List("--server=false")) && p.containsSlice(List("--workspace", runDir.toString)), p)
    val out = Path.of(p(p.indexOf("-o") + 1)).getFileName.toString
    assert(out.startsWith(".commands-") && out.endsWith(".tmp.jar"), out)
    assertEquals(built.dir, Some(runDir), "scala-cli runs in the run dir, not the working directory")
    val jar = jarOf(seen).getFileName.toString
    assertEquals(names(d.resolve("run-cache/jars")), Set(jar, s"$jar.used"), "the temp file was moved, not copied")
    // cleanup knows the names obtain writes: 31 days on, both go
    CommandsJar.cleanup(d.resolve("run-cache/jars"), System.currentTimeMillis() + 31L * 24 * 3600 * 1000)
    assertEquals(names(d.resolve("run-cache/jars")), Set.empty[String])

  test("run: a failed precompile falls back to compiling the commands with the script, says so, and is retried next run"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    script(d)
    val calls = collection.mutable.ListBuffer.empty[List[String]]
    val rec = Recorder()
    val c = ctx(d, path = s"/bin:$bin", spawn = rec.spawn)
    val cc = c.ctx.copy(capture = fakePackage(calls, code = 1, output = "[error] boom"))
    assertEquals(Main.exec(List("run", "--only", "rm", "s.scala", "--", "x"), cc), 0, c.stderr)
    assert(rec.seen.containsSlice(List("s.scala", genArg(rec.seen).toString, "--", "x")), rec.seen)
    assertEquals(rec.seen.count(_ == "--jar"), 1, s"only core's: ${rec.seen}")
    assert(c.stderr.contains("could not precompile the commands (scala-cli exit 1)") && !c.stderr.contains("boom"), c.stderr)
    assertEquals(Main.exec(List("run", "--verbose", "--only", "rm", "s.scala"), cc), 0, c.stderr)
    assert(c.stderr.contains("[error] boom"), c.stderr)
    assertEquals(calls.size, 2, "a failure is not remembered")
    assertEquals(names(d.resolve("run-cache/jars")), Set.empty[String], "no temp file left")
    val thrown = c.ctx.copy(capture = (_, _, _) => throw java.io.IOException("cannot run"))
    assertEquals(Main.exec(List("run", "--only", "rm", "s.scala"), thrown), 0, c.stderr)
    assert(rec.seen.contains(genArg(rec.seen).toString), rec.seen)
    // scala-cli never ran: the reason, no exit code, no pointer to its output
    val last = c.stderr.linesIterator.filter(_.contains("could not precompile")).toList.last
    assert(last.contains("could not run scala-cli: java.io.IOException: cannot run") && !last.contains("exit -1") &&
      !last.contains("--verbose"), last)

  test("run: a jar that cannot be moved into place is reported as that, and the run falls back to the source"):
    val d = tmp()
    val bin = fakeScalaCli(d)
    script(d)
    val jars = Files.createDirectories(d.resolve("run-cache/jars"))
    val rec = Recorder()
    val c = ctx(d, path = s"/bin:$bin", spawn = rec.spawn)
    // the build writes its jar, then the jars directory turns read-only: the rename into place fails
    val cc = c.ctx.copy(capture = (cmd, _, _) => {
      Files.writeString(Path.of(cmd(cmd.indexOf("-o") + 1)), "jar"); jars.toFile.setWritable(false); 0 })
    try
      assertEquals(Main.exec(List("run", "--only", "rm", "s.scala"), cc), 0, c.stderr)
      assert(c.stderr.contains("could not move the jar into place") && !c.stderr.contains("wrote no jar"), c.stderr)
      assert(rec.seen.contains(genArg(rec.seen).toString), s"fell back to the source: ${rec.seen}")
    finally jars.toFile.setWritable(true)

  test("run: the jar's key covers the source, the compile options and core's content (a jar or a classes dir)"):
    val d = tmp()
    val src  = Files.writeString(d.resolve("Commands.scala"), "object A")
    val core = Files.createDirectories(d.resolve("classes/zubr"))
    Files.writeString(core.resolve("Exec.class"), "1")
    val args = List("--scala", "3.9.0", "--jar", core.getParent.toString)
    val k1 = CommandsJar.fingerprint(src, args)
    assertEquals(CommandsJar.fingerprint(src, args), k1, "stable")
    Files.writeString(core.resolve("Exec.class"), "2")
    val k2 = CommandsJar.fingerprint(src, args)
    assertNotEquals(k2, k1, "core rebuilt in place")
    assertNotEquals(CommandsJar.fingerprint(src, List("--scala", "3.8.0") ++ args.drop(2)), k2, "another Scala")
    Files.writeString(src, "object B")
    assertNotEquals(CommandsJar.fingerprint(src, args), k2, "other commands")
    val jar = Files.writeString(d.resolve("core.jar"), "x")
    val kj = CommandsJar.fingerprint(src, List("--jar", jar.toString))
    Files.writeString(jar, "y")
    assertNotEquals(CommandsJar.fingerprint(src, List("--jar", jar.toString)), kj, "a core jar republished in place")

  test("run: jars unused for 30 days are deleted, recently used ones stay; failed builds' leftovers go after a day; " +
      "files zubr never writes stay, however old"):
    val d = Files.createDirectories(tmp().resolve("jars"))
    val now = System.currentTimeMillis()
    def file(n: String, days: Double): Unit =
      Files.setLastModifiedTime(Files.writeString(d.resolve(n), "x"),
        java.nio.file.attribute.FileTime.fromMillis(now - (days * 24 * 3600 * 1000).toLong))
    def key(c: Char) = s"commands-${c.toString * 32}" // as obtain names a jar: 32 lower-case hex digits
    file(s"${key('a')}.jar", 40); file(s"${key('a')}.jar.used", 31)
    file(s"${key('b')}.jar", 40); file(s"${key('b')}.jar.used", 2)
    file(s"${key('c')}.jar", 3)       // never marked: its own age counts
    file(s"${key('d')}.jar.used", 1)  // its jar was deleted by hand
    file(s".${key('e')}-zubr-1.tmp.jar", 2); file(s".${key('f')}-zubr-2.tmp.jar", 0.5)
    file("unrelated.txt", 100)
    // names zubr never writes (upper-case hex: a letter no other name here uses, as APFS ignores case)
    val mine = List("commands-mine.jar", "commands-notes.jar.used", ".commands-mine.tmp.jar", s"${key('E')}.jar")
    mine.foreach(file(_, 400))
    CommandsJar.cleanup(d, now)
    assertEquals(names(d), Set(s"${key('b')}.jar", s"${key('b')}.jar.used", s"${key('c')}.jar",
      s".${key('f')}-zubr-2.tmp.jar", "unrelated.txt") ++ mine)

  test("captureSpawn: output that is not UTF-8 is shown with replacement characters, and the exit code still comes back"):
    val lines = collection.mutable.ListBuffer.empty[String]
    val code  = Ctx.captureSpawn(List("/bin/sh", "-c", "printf 'a\\377b\\n'; printf 'next\\n'; exit 3"), tmp(),
      l => { lines += l; () })
    assertEquals((code, lines.toList), (3, List("a\uFFFDb", "next")))

  // ---- end to end (needs scala-cli; macOS) ----
  private def scalaCli = sys.env.getOrElse("PATH", "").split(':').map(Path.of(_, "scala-cli")).find(Files.isExecutable)

  private def e2e(script: String, args: List[String], opts: List[String] = Nil, dir: Option[Path] = None)
      : (Int, Captured, Path) =
    val d = dir.getOrElse(tmp())
    Files.copy(repo.resolve(s"cli/src/test/resources/fixtures/$script"), d.resolve(script))
    val c = ctx(d, path = s"/usr/bin:/bin:${scalaCli.get.getParent}")
    val cc = c.ctx.copy(scalaCliExtra = List("--server=false"))
    (Main.exec(List("run") ++ opts ++ List(script, "--") ++ args, cc), c, d)

  test("e2e: cleanup.scala deletes the *.tmp files and nothing else"):
    assume(scalaCli.isDefined, "scala-cli not on PATH")
    val d = tmp()
    val work = Files.createDirectories(d.resolve("cache")) // in the working directory: the default sandbox allows it
    List("a.tmp", "b.tmp", "keep.txt").foreach(n => Files.writeString(work.resolve(n), n))
    val (code, c, _) = e2e("cleanup.scala", List("cache"), dir = Some(d))
    assertEquals(code, 0, c.stdout + c.stderr)
    assertEquals(Files.list(work).toArray.map(_.toString.split('/').last).toList, List("keep.txt"))
    assert(!Files.exists(d.resolve(".zubr")), "run leaves nothing in the working directory")
    val left = Files.list(d).toArray.map(_.toString.split('/').last).toList
      .filterNot(Set("cleanup.scala", "defs-cache.json", "run-cache", "cache"))
    assertEquals(left, Nil, "no .scala-build/.bsp next to the script either")

  test("e2e: the default sandbox: cleanup outside the working directory is refused; --allow-write permits it"):
    assume(scalaCli.isDefined && zubr.Exec.sandboxAvailable, "needs scala-cli and macOS sandbox-exec")
    val work = Files.createTempDirectory("cleanup-outside") // a sibling of the script's dir, not inside it
    List("a.tmp", "keep.txt").foreach(n => Files.writeString(work.resolve(n), n))
    val (code, c, _) = e2e("cleanup.scala", List(work.toString))
    val all = c.stdout + c.stderr
    // a refused rm makes find (and the script) fail, not just print an error
    assertNotEquals(code, 0, all)
    assert(all.contains("a.tmp: Operation not permitted"), s"exit $code: $all")
    assert(Files.exists(work.resolve("a.tmp")), "nothing deleted")
    val (code2, c2, _) = e2e("cleanup.scala", List(work.toString), opts = List("--allow-write", work.toString))
    assertEquals(code2, 0, c2.stdout + c2.stderr)
    assertEquals(Files.list(work).toArray.map(_.toString.split('/').last).toList, List("keep.txt"))

  test("e2e: cleanup.scala on a missing directory shows find's own error, not just an exit code"):
    assume(scalaCli.isDefined, "scala-cli not on PATH")
    val (code, c, _) = e2e("cleanup.scala", List("/nonexistent-zubr-cache"))
    val all = c.stdout + c.stderr
    assertNotEquals(code, 0, all)
    assert(all.contains("/nonexistent-zubr-cache: No such file or directory"), all)

  test("e2e: two scripts with the same commands share one jar: only the first run compiles the commands"):
    assume(scalaCli.isDefined, "scala-cli not on PATH")
    val root = tmp()
    def runIn(name: String): (Int, Captured) =
      val d = Files.createDirectories(root.resolve(name))
      Files.copy(repo.resolve("cli/src/test/resources/fixtures/cleanup.scala"), d.resolve("cleanup.scala"))
      Files.writeString(Files.createDirectories(d.resolve("cache")).resolve("x.tmp"), "x")
      val c = ctx(d, path = s"/usr/bin:/bin:${scalaCli.get.getParent}")
      val cc = c.ctx.copy(scalaCliExtra = List("--server=false"), cache = Some(root.resolve("defs.json")),
        runRoot = Some(root.resolve("run-cache")))
      (Main.exec(List("run", "cleanup.scala", "--", "cache"), cc), c)
    val (code1, c1) = runIn("one")
    val (code2, c2) = runIn("two")
    assertEquals((code1, code2), (0, 0), c1.stdout + c1.stderr + c2.stdout + c2.stderr)
    assert(c1.stderr.contains("compiling the commands once"), c1.stderr)
    assert(!c2.stderr.contains("compiling the commands once") && !c2.stderr.contains("could not"), c2.stderr)
    assertEquals(names(root.resolve("run-cache/jars")).count(_.endsWith(".jar")), 1)
    for n <- List("one", "two") do assert(!Files.exists(root.resolve(s"$n/cache/x.tmp")), s"$n: the script ran")

  test("e2e: oops.scala does not compile: cmd.rm requires FileWrite"):
    assume(scalaCli.isDefined, "scala-cli not on PATH")
    val (code, c, _) = e2e("oops.scala", List("/nonexistent"))
    val all = c.stdout + c.stderr
    assertNotEquals(code, 0)
    // the compiler's implicitNotFound text (the script's comment quotes only its start)
    assert(all.contains("cmd.rm requires FileWrite. Wrap the call: Caps.grant[FileWrite] { ... } (scripts) or Agent.requestPermissions"), all)
    assert(all.contains("oops.scala:8"), all) // reported at the call
    assert(!all.contains("Commands.scala:"), all) // the generated code itself compiled
