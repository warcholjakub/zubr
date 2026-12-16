package zubr

import java.nio.file.{Files, Path}

/** The library default sandbox every program gets without host rules: writes only in the working and temp dirs, no
 *  secrets, none of the host-only rules; configurable only before the first command; refused where no sandbox
 *  exists. Commands run as Unrestricted, so no rules derived from permissions apply.
 */
class DefaultSandboxSuite extends munit.FunSuite:
  private val props = List("zubr.sandbox", "zubr.sandbox.allowWrite", "zubr.sandbox.allowRead")
  private def reset(): Unit =
    Sandbox.resetForTests(); Exec.resetWorkingDirForTests(); props.foreach(System.clearProperty)
  override def beforeEach(c: BeforeEach): Unit = reset()
  override def afterEach(c: AfterEach): Unit   = reset()

  private def mac(): Unit = assume(Exec.sandboxAvailable, "needs macOS sandbox-exec")
  private def tmp(): Path = Files.createTempDirectory("zubr-dflt").toRealPath()

  /** A user-writable directory that is neither the working directory nor a temp dir: the per-user cache dir
   *  (`getconf DARWIN_USER_CACHE_DIR`; the test JVM's java.io.tmpdir is under target/, so not its sibling).
   */
  private def outside(): Path =
    val p = ProcessBuilder("/usr/bin/getconf", "DARWIN_USER_CACHE_DIR").start()
    val c = Path.of(String(p.getInputStream.readAllBytes()).trim)
    assume(p.waitFor() == 0 && Files.isDirectory(c), s"no per-user cache dir: $c")
    val d = Files.createTempDirectory(c, "zubr-dflt-out").toRealPath()
    for inside <- List(sys.props("user.dir"), sys.props("java.io.tmpdir")) do
      assert(!d.startsWith(Path.of(inside).toRealPath()), s"$d is under $inside")
    d

  private def run(path: String, args: String*): Result = Exec.run(Exec.target(path, "Unrestricted"), args, ExecOptions.Default)

  /** The fixed rules (the default must sandbox). */
  private def rules(): Sandbox.Rules = Sandbox.rulesNow().getOrElse(fail("the default must sandbox"))

  /** Whether `r` lets commands write under `root`: a writable-root param holding it, named in the profile. */
  private def writable(r: Sandbox.Rules, root: String): Boolean =
    r.params.exists((k, v) => v == root && r.profile.contains(s"""(subpath (param "$k"))"""))

  test("default rules: write-only-in cwd + TMPDIR, the usual secrets, no host-only rules (terminals, sockets)"):
    val r = rules()
    assert(!r.host)
    val tmpDir = Path.of(System.getProperty("java.io.tmpdir")).toRealPath().toString
    val cwd    = Path.of(sys.props("user.dir")).toRealPath().toString
    for root <- List(tmpDir, cwd) do assert(writable(r, root), s"$root in ${r.params}\n${r.profile}")
    assert(r.profile.contains("""(subpath "/private/tmp")"""), r.profile)
    for secret <- List(".ssh", ".aws", ".gnupg", ".netrc") do
      assert(r.profile.contains(Sandbox.toRegexForTests(secret)), s"$secret in\n${r.profile}")
    assert(!r.profile.contains(Sandbox.noTerminals) && !r.profile.contains("lsopen"), r.profile)
    val argv = Sandbox.argvFor(Exec.target("/bin/echo", "NetAccess"), Nil, Some(r), available = true)
    assert(!argv(argv.indexOf("-p") + 1).contains("unix-socket"), "no socket rule in the library default")

  test("ExecOptions.cwd: a secret directory is reported like a missing one; one made readable is a directory"):
    val d = Files.createDirectories(tmp().resolve(".ssh/keys"))
    def in(c: String) = Exec.run(Exec.target("/bin/pwd", "FileRead"), Nil, ExecOptions(cwd = Some(c)))
    for c <- List(d.toString, s"$d/../keys", d.getParent.resolveSibling("none").toString) do
      assertEquals(intercept[IllegalArgumentException](in(c)).getMessage,
        s"requirement failed: zubr: cwd is not an existing directory: '$c'")
    mac()
    reset()
    Sandbox.allowRead(".ssh")
    assertEquals(in(d.toString).stdout.trim, d.toString)

  test("default at run time: a write outside cwd/TMPDIR is refused; inside it works (positive control)"):
    mac()
    val out = outside(); val in = tmp()
    try
      val denied = run("/bin/mkdir", out.resolve("x").toString)
      assert(!denied.ok && denied.stderr.contains("Operation not permitted"), denied.toString)
      assert(!Files.exists(out.resolve("x")))
      assert(run("/bin/mkdir", in.resolve("x").toString).ok)
      assert(Files.isDirectory(in.resolve("x")))
    finally Files.deleteIfExists(out)

  test("a refusal by the default sandbox says so and how to widen it; other failures and host rules get no hint"):
    mac()
    val out = outside(); val in = tmp()
    try
      val denied = run("/bin/mkdir", out.resolve("x").toString)
      assert(denied.stderr.contains("zubr: probably refused by the default sandbox"), denied.stderr)
      assert(denied.stderr.contains("--allow-write") && denied.stderr.contains("Sandbox.allowWrite"), denied.stderr)
      val exists = run("/bin/mkdir", in.toString) // fails, but not because of the sandbox
      assert(!exists.ok && !exists.stderr.contains("zubr:"), exists.stderr)
      reset()
      Exec.installPathRules(Nil, Nil, List(in.toString))
      val host = run("/bin/mkdir", out.resolve("y").toString)
      assert(!host.ok && !host.stderr.contains("zubr:"), host.stderr)
    finally Files.deleteIfExists(out)

  test("home as the working directory is not writable (nor any ancestor of it), and a note says why"):
    val home = sys.props("user.home")
    val tmpDir = sys.props("java.io.tmpdir")
    for cwd <- List(home, Path.of(home).getParent.toString) do
      val (roots, notes) = Sandbox.defaultRoots(cwd, tmpDir, Nil, home)
      assert(!roots.contains(cwd), s"$cwd in $roots")
      assert(notes.exists(_.contains("--allow-write")), notes)
    val proj = tmp().toString // exists (a dir that does not is left out)
    assertEquals(Sandbox.defaultRoots(proj, tmpDir, Nil, home), (List(proj, tmpDir), Nil))
    // asked for explicitly: allowed
    assert(Sandbox.defaultRoots(home, tmpDir, List(home), home)._1.contains(home))

  test("a JVM temp dir that is home (or contains it) is not a writable root either"):
    val home = sys.props("user.home")
    val proj = tmp().toString
    val (roots, notes) = Sandbox.defaultRoots(proj, home, Nil, home)
    assertEquals(roots, List(proj))
    assert(notes.exists(n => n.contains("temp dir") && n.contains(home)), notes)

  test("a root that cannot be one (control character in the name, deleted dir) is left out with a note"):
    val ctl  = Files.createDirectories(tmp().resolve("say\u0007hi"))
    val gone = tmp(); Files.delete(gone)
    val (roots, notes) = Sandbox.defaultRoots(ctl.toString, sys.props("java.io.tmpdir"), List(gone.toString), sys.props("user.home"))
    assertEquals(roots, List(sys.props("java.io.tmpdir")))
    assertEquals(notes.size, 2, notes)
    Exec.installWorkingDir(ctl.toString)
    assert(Sandbox.rulesNow().isDefined, "every command must not fail because of the working directory's name")

  test("a working directory with quotes or backslashes in its name is a writable root (a -D value, not profile text)"):
    val q = Files.createDirectories(tmp().resolve("say \"hi\" \\ x"))
    val tmpDir = sys.props("java.io.tmpdir")
    assertEquals(Sandbox.defaultRoots(q.toString, tmpDir, Nil, sys.props("user.home")), (List(q.toString, tmpDir), Nil))
    mac()
    Exec.installWorkingDir(q.toString)
    assert(run("/usr/bin/touch", q.resolve("f").toString).ok)
    assert(Files.exists(q.resolve("f")))

  test("the firmlink spelling /System/Volumes/Data/... is treated as the path it names"):
    val home = sys.props("user.home")
    val (r1, n1) = Sandbox.defaultRoots(s"/System/Volumes/Data$home", sys.props("java.io.tmpdir"), Nil, home)
    assert(!r1.exists(_.endsWith(home)) && n1.nonEmpty, s"$r1 $n1")
    val proj = Files.createDirectories(tmp().resolve("p")).toString
    assume(proj.startsWith("/Users/") || proj.startsWith("/private/"), proj)
    val (r2, _) = Sandbox.defaultRoots(s"/System/Volumes/Data$proj", sys.props("java.io.tmpdir"), Nil, home)
    assert(r2.contains(proj), r2)

  test("no sandbox hint for an EPERM that is not about a path (kill of another user's process)"):
    mac()
    val r = run("/bin/kill", "-0", "1")
    assert(!r.ok && r.stderr.contains("Operation not permitted"), r.toString)
    assert(!r.stderr.contains("zubr:"), r.stderr)

  test(".env.example & co. are ordinary files; .env.local/.env.production and more credential stores are secret"):
    val s = Sandbox.DefaultSecrets
    assert(!s.contains(".env.*"), s)
    for n <- List(".env", ".env.local", ".env.*.local", ".env.production", ".env.development", ".env.test",
        ".env.staging", "~/.config/git/credentials", "~/.terraformrc", "~/.cargo/credentials", "~/.cargo/credentials.toml")
    do assert(s.contains(n), s"$n in $s")
    mac()
    val d = tmp()
    val example = Files.writeString(d.resolve(".env.example"), "KEY=")
    val prod    = Files.writeString(d.resolve(".env.production"), "KEY=SECRET")
    assertEquals(run("/bin/cat", example.toString).stdout, "KEY=")
    assert(run("/usr/bin/touch", d.resolve(".env.sample").toString).ok, "git checkout must be able to write it")
    val p = run("/bin/cat", prod.toString)
    assert(!p.ok && !p.stdout.contains("SECRET"), p.toString)

  test("a bad property fails every command without printing notes again and again"):
    val err = java.io.ByteArrayOutputStream(); val old = System.err
    Exec.installWorkingDir(sys.props("user.home")) // would print the home note
    System.setProperty("zubr.sandbox.allowRead", ".nope")
    System.setErr(java.io.PrintStream(err))
    try for _ <- 1 to 3 do intercept[IllegalArgumentException](Sandbox.rulesNow())
    finally System.setErr(old)
    assertEquals(err.toString, "")

  test("default secrets also cover tokens outside the classic list (gh, gcloud, git credentials, keychains)"):
    val home = sys.props("user.home")
    val p = rules().profile
    for name <- List(".git-credentials", ".pgpass", ".vault-token", ".terraform.d") do
      assert(p.contains(Sandbox.toRegexForTests(name)), s"$name in\n$p")
    for sub <- List(".config/gh", ".config/gcloud", "Library/Keychains") do
      assert(p.contains(Sandbox.absRegexForTests(s"$home/$sub")), s"~/$sub expanded in\n$p")
      assert(Sandbox.DefaultSecrets.contains(s"~/$sub"), Sandbox.DefaultSecrets)

  test("default at run time: secrets cannot be read anywhere, ordinary files can"):
    mac()
    val d = tmp()
    val ssh = Files.writeString(Files.createDirectories(d.resolve(".ssh")).resolve("id_ed25519"), "KEY")
    val env = Files.writeString(d.resolve(".env.local"), "TOKEN")
    val ok  = Files.writeString(d.resolve("notes.txt"), "fine")
    for f <- List(ssh, env) do
      val r = run("/bin/cat", f.toString)
      assert(!r.ok && !r.stdout.contains("KEY") && !r.stdout.contains("TOKEN"), r.toString)
    val gitCreds = Files.writeString(d.resolve(".git-credentials"), "https://u:GHTOKEN@github.com")
    val g = run("/bin/cat", gitCreds.toString)
    assert(!g.ok && !g.stdout.contains("GHTOKEN"), g.toString)
    assertEquals(run("/bin/cat", ok.toString).stdout, "fine")

  test("Sandbox.allowRead(secret): read only — readable, still not writable; other secrets stay blocked"):
    mac()
    val d = tmp()
    val ssh = Files.createDirectories(d.resolve(".ssh"))
    val cfg = Files.writeString(ssh.resolve("config"), "Host x")
    val aws = Files.writeString(Files.createDirectories(d.resolve(".aws")).resolve("credentials"), "AWSKEY")
    Sandbox.allowRead(".ssh")
    assertEquals(run("/bin/cat", cfg.toString).stdout, "Host x")
    val w = run("/usr/bin/touch", ssh.resolve("new").toString)
    assert(!w.ok && !Files.exists(ssh.resolve("new")), w.toString)
    val a = run("/bin/cat", aws.toString)
    assert(!a.ok && !a.stdout.contains("AWSKEY"), a.toString)

  test("Sandbox.allowRead: only names from DefaultSecrets (a typo must not pass silently); frozen like the rest"):
    val e = intercept[IllegalArgumentException](Sandbox.allowRead(".shh"))
    assert(e.getMessage.contains("DefaultSecrets"), e.getMessage)
    Sandbox.allowRead("~/.config/gh") // the ~/ form, as listed
    val p = rules().profile
    val gh = Sandbox.absRegexForTests(s"${sys.props("user.home")}/.config/gh")
    assert(p.contains(s"""(deny file-write* (regex #"$gh"))"""), p)
    assert(!p.contains(s"""(deny file-read* file-write* process-exec* (regex #"$gh"))"""), p)
    intercept[SecurityException](Sandbox.allowRead(".ssh"))

  test("system property zubr.sandbox.allowRead (set by zubr run --allow-read)"):
    System.setProperty("zubr.sandbox.allowRead", s".ssh${java.io.File.pathSeparator}.aws")
    val p = rules().profile
    for n <- List(".ssh", ".aws") do
      assert(p.contains(s"""(deny file-write* (regex #"${Sandbox.toRegexForTests(n)}"))"""), s"$n in\n$p")
    reset()
    System.setProperty("zubr.sandbox.allowRead", ".nope")
    intercept[IllegalArgumentException](Sandbox.rulesNow())

  test("Sandbox.allowWrite before the first command widens the writable dirs"):
    mac()
    val out = outside()
    try
      Sandbox.allowWrite(out.toString)
      assert(run("/bin/mkdir", out.resolve("x").toString).ok)
      Files.delete(out.resolve("x"))
    finally Files.deleteIfExists(out)

  test("Sandbox.allowWrite: absolute existing directories only, checked at the call"):
    intercept[IllegalArgumentException](Sandbox.allowWrite("relative/dir"))
    intercept[IllegalArgumentException](Sandbox.allowWrite("/nonexistent-zubr-dir"))
    intercept[IllegalArgumentException](Sandbox.allowWrite("/")) // everything writable: never a root

  test("Sandbox.off before the first command: no sandbox at all"):
    Sandbox.off()
    assertEquals(Sandbox.rulesNow(), None)
    assertEquals(Sandbox.argvFor(Exec.target("/bin/echo"), Seq("a"), Sandbox.rulesNow(), available = false), List("/bin/echo", "a"))

  test("the first command freezes the rules: allowWrite and off are refused afterwards"):
    mac()
    assert(run("/bin/echo", "x").ok)
    val d = tmp()
    for (what, call) <- List[(String, () => Unit)]("allowWrite" -> (() => Sandbox.allowWrite(d.toString)), "off" -> (() => Sandbox.off()))
    do
      val e = intercept[SecurityException](call())
      assert(e.getMessage.contains("first command"), s"$what: ${e.getMessage}")

  test("finding the uid (RootCheck, also run by hosts at startup) does not freeze the rules"):
    RootCheck.currentEuid()
    Sandbox.off()
    assertEquals(Sandbox.rulesNow(), None)

  test("host rules win: installPathRules replaces the default, even after it froze; then no allowWrite/off"):
    mac()
    assert(run("/bin/echo", "x").ok) // default frozen
    Exec.installPathRules(List(".claw"), Nil)
    val r = Sandbox.rulesNow().get
    assert(r.host && r.profile.contains(Sandbox.noTerminals), r.profile)
    intercept[SecurityException](Sandbox.off())
    intercept[SecurityException](Exec.installPathRules(Nil, Nil)) // still once only

  test("host rules installed first: Sandbox.off cannot remove them"):
    Exec.installPathRules(List(".claw"), Nil)
    val e = intercept[SecurityException](Sandbox.off())
    assert(e.getMessage.contains("host"), e.getMessage)
    assert(Sandbox.rulesNow().exists(_.host))

  test("no OS sandbox (Linux): the default refuses commands and says how to opt out"):
    val e = intercept[SecurityException](Sandbox.argvFor(Exec.target("/bin/echo"), Nil, Some(rules()), available = false))
    assert(e.getMessage.contains("Sandbox.off()") && e.getMessage.contains("--no-sandbox"), e.getMessage)

  test("system properties (set by zubr run): zubr.sandbox=off and zubr.sandbox.allowWrite"):
    System.setProperty("zubr.sandbox", "off")
    assertEquals(Sandbox.rulesNow(), None)
    reset()
    val a = tmp(); val b = tmp()
    System.setProperty("zubr.sandbox.allowWrite", s"$a${java.io.File.pathSeparator}$b")
    val r = rules()
    assert(writable(r, a.toString) && writable(r, b.toString), s"${r.params}\n${r.profile}")
