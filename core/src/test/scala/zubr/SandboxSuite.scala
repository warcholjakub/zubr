package zubr

import java.nio.file.{Files, Path}

/** Host path rules: TACIT's classified / read-only rules only guard its own file API, so the host installs the same
 *  patterns for commands, which run under sandbox-exec (refused where there is none). Commands run as Unrestricted
 *  unless a test is about permissions, so only the host's rules apply.
 */
class SandboxSuite extends munit.FunSuite:
  override def beforeEach(c: BeforeEach): Unit = Sandbox.resetForTests()
  override def afterEach(c: AfterEach): Unit   = Sandbox.resetForTests()

  private def tmp(): Path = Files.createTempDirectory("zubr-sbx").toRealPath()
  private def mac(): Unit = assume(Exec.sandboxAvailable, "needs macOS sandbox-exec")

  /** Runs `path args` as an Unrestricted command. */
  private def u(path: String, args: String*): Result = Exec.run(Exec.target(path, "Unrestricted"), args, ExecOptions.Default)

  /** Runs `sh -c script` (the shell is a child of sandbox-exec, so this also shows inheritance). */
  private def sh(script: String): Result = u("/bin/sh", "-c", script)

  /** Positive control for refusal-only tests: a profile that does not parse refuses EVERY command, which
   *  would make "refused" pass for the wrong reason.
   */
  private def profileParses(): Unit = assert(sh("echo ok").stdout.trim == "ok", "the profile must parse")

  private val hostRules = Sandbox.Rules("", Nil, host = true)

  /** The `-p` profile in a sandbox-exec argv. */
  private def profileIn(argv: List[String]): String = argv(argv.indexOf("-p") + 1)

  // ---- argv / fail closed (any platform) ----

  test("without rules a command runs directly; with rules it runs under sandbox-exec"):
    val echo = Exec.target("/bin/echo")
    assertEquals(Sandbox.argvFor(echo, Seq("a"), None, available = true), List("/bin/echo", "a"))
    val wrapped = Sandbox.argvFor(echo, Seq("a"), Some(hostRules), available = true)
    assertEquals(wrapped.head, "/usr/bin/sandbox-exec")
    assertEquals(wrapped.takeRight(2), List("/bin/echo", "a"))
    assert(profileIn(wrapped).contains(Sandbox.noNetwork) && !profileIn(wrapped).contains("(allow network"),
      "without NetAccess no socket at all, the resolver's included")
    val net = Sandbox.argvFor(Exec.target("/bin/echo", "NetAccess"), Nil, Some(hostRules), available = true)
    assert(profileIn(net).contains(Sandbox.noUnixSockets), "with NetAccess: UNIX sockets denied but the resolver")
    val u = Sandbox.argvFor(Exec.target("/bin/echo", "Unrestricted"), Nil, Some(hostRules), available = true)
    assert(!profileIn(u).contains("unix-socket") && !profileIn(u).contains("network"), profileIn(u))

  test("fail closed: rules installed but no sandbox available -> every command is refused"):
    val e = intercept[SecurityException](Sandbox.argvFor(Exec.target("/bin/echo"), Nil, Some(hostRules), available = false))
    assert(e.getMessage.contains("sandbox"), e.getMessage)

  test("install: once only; patterns must be absolute or slash-free and non-empty"):
    for bad <- List("", "/", "rel/path", "a/b/") do
      intercept[IllegalArgumentException](Exec.installPathRules(classified = List(bad), readOnly = Nil))
    intercept[IllegalArgumentException](Exec.installPathRules(classified = Nil, readOnly = List("x/y")))
    Exec.installPathRules(List("/nonexistent-zubr"), Nil)
    val e = intercept[SecurityException](Exec.installPathRules(Nil, Nil))
    assert(e.getMessage.contains("already installed"), e.getMessage)

  // ---- behaviour under the real sandbox (macOS) ----

  test("ExecOptions.cwd: a classified directory is reported like a missing one, so the JVM's check reveals nothing"):
    val d = tmp()
    for p <- List("secret/inner", "open/hush/inner", "open/plain") do Files.createDirectories(d.resolve(p))
    Exec.installPathRules(classified = List(s"$d/secret", "hush"), readOnly = Nil)
    def in(c: String) = Exec.run(Exec.target("/bin/pwd", "FileRead"), Nil, ExecOptions(cwd = Some(c)))
    for c <- List(s"$d/secret/inner", s"$d/secret", s"$d/open/hush/inner", s"$d/open/plain/none") do
      assertEquals(intercept[IllegalArgumentException](in(c)).getMessage,
        s"requirement failed: zubr: cwd is not an existing directory: '$c'")
    mac()
    assertEquals(in(s"$d/open/plain").stdout.trim, s"$d/open/plain")

  test("host patterns and roots spelled through the /System/Volumes/Data firmlink mean their short paths"):
    mac()
    val d = tmp()
    Files.createDirectories(d.resolve("secret")); Files.writeString(d.resolve("secret/f"), "s")
    Files.createDirectories(d.resolve("w"))
    val long = s"/System/Volumes/Data$d"
    assume(Files.isDirectory(Path.of(long)), "no firmlink spelling of the temp dir here")
    Exec.installPathRules(classified = List(s"$long/secret"), readOnly = Nil, writableRoots = List(s"$long/w"))
    for p <- List(s"$d/secret/f", s"$long/secret/f") do assert(!sh(s"cat '$p'").ok, s"classified, read as $p")
    assert(sh(s"touch '$d/w/x'").ok, "a writable root spelled long is writable")
    assert(!sh(s"touch '$d/y'").ok, "and nothing else is")

  test("classified dir: no read, list, write, create, rename, also via a symlink and from child processes"):
    mac()
    val d = tmp(); val state = Files.createDirectories(d.resolve("state")); val f = Files.writeString(state.resolve("id.json"), "SECRET")
    Files.createSymbolicLink(d.resolve("link"), f)
    Exec.installPathRules(List(s"$state/"), Nil) // trailing slash as capybaraclaw sends it
    for (what, script) <- List(
        "cat" -> s"cat '$f'", "ls" -> s"ls '$state'", "symlink" -> s"cat '${d.resolve("link")}'",
        "nested child" -> s"sh -c \"cat '$f'\"", "write" -> s"echo pwn > '$f'", "create" -> s"touch '$state/new'",
        "rename" -> s"mv '$state' '$d/moved'", "rename parent" -> s"mv '$d' '$d-moved'", "hard link out" -> s"ln '$f' '$d/h'")
    do
      val r = sh(script)
      assert(!r.ok && !r.stdout.contains("SECRET"), s"$what: $r")
    assertEquals(Files.readString(f), "SECRET")
    assert(!Files.exists(state.resolve("new")) && !Files.exists(d.resolve("h")))
    assert(sh(s"touch '$d/elsewhere'").ok, "files outside the patterns stay writable")

  test("read-only paths: read ok; write, delete, create (even if absent yet) refused"):
    mac()
    val wd = tmp(); val cfg = Files.writeString(wd.resolve("claw.json"), "{}"); val plugins = Files.createDirectories(wd.resolve("plugins"))
    Exec.installPathRules(Nil, List(cfg.toString, plugins.toString, wd.resolve("CLAW.md").toString))
    assertEquals(sh(s"cat '$cfg'").stdout, "{}")
    for (what, script) <- List(
        "write" -> s"echo pwn > '$cfg'", "delete" -> s"rm '$cfg'", "jar into dir" -> s"touch '$plugins/evil.jar'",
        "replace dir" -> s"mv '$plugins' '$wd/old'", "absent file" -> s"echo x > '$wd/CLAW.md'", "case" -> s"echo x > '$wd/CLAW.JSON'")
    do assert(!sh(script).ok, what)
    assertEquals(Files.readString(cfg), "{}")
    assert(!Files.exists(wd.resolve("CLAW.md")) && !Files.exists(plugins.resolve("evil.jar")))
    assert(sh(s"touch '$wd/notes.txt'").ok)

  test("component patterns match at any depth, as globs, case-insensitively"):
    mac()
    val d = tmp()
    def secret(rel: String): Path =
      val p = d.resolve(rel); Files.createDirectories(p.getParent); Files.writeString(p, "SECRET")
    Exec.installPathRules(List(".ssh", ".env.*"), Nil)
    for p <- List(secret("a/.ssh/id"), secret("b/c/.env.local"), secret("x/.Ssh/k")) do
      assert(!sh(s"cat '$p'").stdout.contains("SECRET"), p.toString)
    assertEquals(sh(s"cat '${secret("a/.envx")}' '${secret("a/ssh/k")}'").stdout, "SECRETSECRET")

  test("absolute glob patterns: matches and descendants refused, others not"):
    mac()
    val d = tmp()
    Files.createDirectories(d.resolve("k.key")); Files.writeString(d.resolve("k.key/inner"), "SECRET")
    Files.writeString(d.resolve("a.key"), "SECRET"); Files.writeString(d.resolve("a.txt"), "ok")
    Exec.installPathRules(List(s"$d/*.key"), Nil)
    assert(!sh(s"cat '$d/a.key'").ok); assert(!sh(s"cat '$d/k.key/inner'").ok)
    assertEquals(sh(s"cat '$d/a.txt'").stdout, "ok")

  test("paths with quotes, backslashes, spaces and $ are still protected (fail-safe regex)"):
    mac()
    val d = tmp().resolve("we\"ird \\ $x (1)"); Files.createDirectories(d); val f = Files.writeString(d.resolve("f"), "SECRET")
    Exec.installPathRules(List(d.toString), Nil)
    profileParses()
    val r = u("/bin/cat", f.toString)
    assert(!r.ok && !r.stdout.contains("SECRET"), r.toString)

  test("brace globs cover every alternative (they over-approximate to any component text)"):
    mac()
    val d = tmp()
    for n <- List("a.key", "bb.key", "ccc.key") do Files.writeString(d.resolve(n), "SECRET")
    Files.writeString(d.resolve("a.txt"), "ok")
    Exec.installPathRules(List(s"$d/{a,bb}.key"), Nil)
    profileParses()
    for n <- List("a.key", "bb.key") do assert(!sh(s"cat '$d/$n'").ok, n)
    assertEquals(sh(s"cat '$d/a.txt'").stdout, "ok")

  test("a path given through a symlink is protected at its real location"):
    mac()
    val d = tmp(); val real = Files.createDirectories(d.resolve("real")); Files.writeString(real.resolve("f"), "SECRET")
    val link = Files.createSymbolicLink(d.resolve("link"), real)
    Exec.installPathRules(List(link.toString), Nil)
    profileParses()
    assert(!u("/bin/cat", real.resolve("f").toString).ok)
    assert(!sh(s"rm '$link'").ok, "the symlink the host named cannot be repointed either")

  test("timeouts still kill the sandboxed command (sandbox-exec execs in place)"):
    mac()
    Exec.installPathRules(List("/nonexistent-zubr"), Nil)
    val t0 = System.nanoTime()
    intercept[RuntimeException](Exec.run(Exec.target("/bin/sleep", "Unrestricted"), Seq("5"), ExecOptions(timeoutMs = 300)))
    assert((System.nanoTime() - t0) / 1_000_000 < 3000)

  // ---- writable roots, deputies, pattern edge cases ----

  test("with writable roots, commands write only there and in /tmp (not home, not trusted jars)"):
    mac()
    val wd = tmp(); val outside = tmp()
    val jar = Files.writeString(outside.resolve("library.jar"), "TRUSTED")
    Files.writeString(wd.resolve("evil.jar"), "EVIL")
    Exec.installPathRules(Nil, Nil, writableRoots = List(wd.toString))
    assert(sh(s"touch '$wd/ok' && echo x > /tmp/zubr-sbx-$$ && rm /tmp/zubr-sbx-$$").ok)
    for (what, script) <- List(
        "cp over a jar" -> s"cp '$wd/evil.jar' '$jar'", "mv out" -> s"mv '$wd/ok' '$outside/ok'",
        "home" -> s"touch '${System.getProperty("user.home")}/.zubr-sbx-probe'",
        "through a symlink" -> s"ln -s '$outside' '$wd/l' && echo x > '$wd/l/f'")
    do assert(!sh(script).ok, what)
    assertEquals(Files.readString(jar), "TRUSTED")
    assert(sh(s"cat '$jar'").stdout == "TRUSTED", "reading elsewhere is still allowed")

  test("writable roots must be absolute existing directories without control characters"):
    val d = tmp()
    val ctl = Files.createDirectories(d.resolve("a\nb"))
    for bad <- List("rel", d.resolve("missing").toString, ctl.toString) do
      intercept[IllegalArgumentException](Exec.installPathRules(Nil, Nil, writableRoots = List(bad)))

  test("writable roots reach the sandbox as -D params: quotes and backslashes need no escaping and change nothing"):
    val d = tmp(); val odd = Files.createDirectories(d.resolve("say \"hi\" \\ there"))
    Exec.installPathRules(Nil, Nil, writableRoots = List(odd.toString))
    val r = Sandbox.rulesNow().get
    assert(r.params.exists(_._2 == odd.toString), r.params)
    assert(!r.profile.contains("say"), s"the path is not profile text:\n${r.profile}")
    mac()
    val outside = tmp()
    assert(sh(s"touch '$odd/inside'").ok, "inside the root (positive control)")
    assert(!sh(s"touch '$outside/f'").ok, "outside it")
    assert(Files.exists(odd.resolve("inside")) && !Files.exists(outside.resolve("f")))

  test("a writable root whose real path reads like profile text cannot add rules (it is a -D value)"):
    mac()
    val d = tmp(); val outside = tmp()
    val target = Files.createDirectories(d.resolve("x\") (allow file-write* (subpath \"/"))
    val link = Files.createSymbolicLink(d.resolve("clean"), target)
    Exec.installPathRules(Nil, Nil, writableRoots = List(link.toString))
    assert(sh(s"touch '$link/inside'").ok, "inside the root (positive control)")
    assert(!sh(s"touch '$outside/f'").ok, "the name did not allow writing elsewhere")
    assert(!Files.exists(outside.resolve("f")))

  test("with path rules, mounts, LaunchServices (open) and Apple Events are denied"):
    val p = Sandbox.rules(Nil, Nil, Nil, host = true).profile
    for op <- List("(deny file-mount file-mount-update)", "(deny lsopen)", "(deny appleevent-send)") do
      assert(p.contains(op), s"$op missing in\n$p")

  test("a glob in a middle component cannot be escaped by moving the matched directory"):
    mac()
    val d = tmp()
    Files.createDirectories(d.resolve("a/secret")); Files.writeString(d.resolve("a/secret/data"), "TOPSECRET")
    Files.createDirectories(d.resolve("p/q/keys")); Files.writeString(d.resolve("p/q/keys/k"), "KEYMATERIAL")
    Exec.installPathRules(List(s"$d/*/secret", s"$d/**/keys"), Nil, writableRoots = List(d.toString))
    assert(sh(s"mkdir -p '$d/b' && mv '$d/a' '$d/b/c'").ok, "moving the parent itself is allowed")
    assert(!sh(s"cat '$d/b/c/secret/data'").stdout.contains("TOPSECRET"))
    val moved = Path.of(s"/tmp/zubr-sbx-moved-${ProcessHandle.current.pid}-${System.nanoTime}")
    try
      sh(s"mv '$d/p' '$moved'")
      assert(!sh(s"cat '$moved/q/keys/k' '$d/p/q/keys/k'").stdout.contains("KEYMATERIAL"))
    finally // the JVM itself is not sandboxed
      if Files.exists(moved) then
        val all = Files.walk(moved); try all.sorted(java.util.Comparator.reverseOrder()).forEach(Files.delete(_)) finally all.close()

  test("'//' is the root (rejected); bracket classes starting with ']' are not narrowed"):
    intercept[IllegalArgumentException](Exec.installPathRules(List("//"), Nil))
    mac()
    val d = tmp(); Files.writeString(d.resolve("abc"), "SECRET"); Files.writeString(d.resolve("]bc"), "SECRET")
    Exec.installPathRules(List(s"$d/[]a]bc"), Nil)
    profileParses()
    assert(!sh(s"cat '$d/abc'").ok); assert(!sh(s"cat '$d/]bc'").ok)

  test("hosts can check rules before a session starts"):
    assert(Exec.checkPathRules(List("/"), Nil, Nil).isLeft)
    assert(Exec.checkPathRules(Nil, Nil, List("relative")).isLeft)
    assertEquals(Exec.checkPathRules(List(".ssh"), List("/x/claw.json"), List(tmp().toString)), Right(()))

  // ---- UNIX sockets and terminals ----

  test("with path rules only Unrestricted commands reach UNIX sockets (deputies: sbt server, ssh-agent)"):
    mac()
    val d = Files.createTempDirectory(Path.of("/tmp"), "zs").toRealPath() // socket paths are limited to 104 bytes
    val state = Files.createDirectories(d.resolve("state"))
    val sock = state.resolve("s")
    val server = java.nio.channels.ServerSocketChannel.open(java.net.StandardProtocolFamily.UNIX)
    val curl = Exec.target("/usr/bin/curl", "FileRead", "NetAccess")
    try
      server.bind(java.net.UnixDomainSocketAddress.of(sock))
      val args = Seq("-sS", "--max-time", "1", "--unix-socket", sock.toString, "http://x/")
      Caps.grant[FileRead & NetAccess & Unrestricted] {
        val ctl = Exec.run(curl, args, ExecOptions.Default, summon[Has[FileRead]], "FileRead", summon[Has[NetAccess]], "NetAccess")
        assertEquals(ctl.exitCode, 28, s"control: under the library default a NetAccess curl connects (then times out): $ctl")
        Exec.installPathRules(List(s"$state/"), Nil) // replaces the default the control fixed
        val viaNet = Exec.run(curl, args, ExecOptions.Default, summon[Has[FileRead]], "FileRead", summon[Has[NetAccess]], "NetAccess")
        assertEquals(viaNet.exitCode, 7, s"a NetAccess command cannot connect: $viaNet")
        val viaU = Exec.run(Exec.target("/usr/bin/curl", "Unrestricted"), args, ExecOptions.Default, summon[Has[Unrestricted]], "Unrestricted")
        assertEquals(viaU.exitCode, 28, s"an Unrestricted command can (the operator's account): $viaU")
      }
    finally
      server.close(); Files.deleteIfExists(sock); Files.deleteIfExists(state); Files.deleteIfExists(d)

  test("name resolution still works for NetAccess commands (the resolver socket is the one exception)"):
    mac()
    assume(scala.util.Try(java.net.InetAddress.getByName("apple.com")).isSuccess, "offline: cannot check DNS")
    Exec.installPathRules(Nil, Nil)
    val r = Exec.run(Exec.target("/usr/bin/dscacheutil", "NetAccess"), Seq("-q", "host", "-a", "name", "apple.com"),
      ExecOptions.Default)
    assert(r.stdout.contains("address"), r.toString)

  test("with path rules no command opens a terminal (no keystroke injection, no fake prompts)"):
    mac()
    val ttys = Option(java.io.File("/dev").list).toList.flatten.filter(_.matches("ttys[0-9]+")).sorted
    val readable = ttys.filter(t => sh(s": < /dev/$t").ok) // control: what is openable without rules
    Exec.installPathRules(Nil, Nil)
    val r = sh("echo FAKE > /dev/tty")
    assert(!r.ok && r.stderr.contains("Operation not permitted"), r.toString)
    // a FileWrite command, which its own rules would let write: the terminal rule alone refuses it
    val tee = Exec.run(Exec.target("/usr/bin/tee", "FileRead", "FileWrite"), Seq("/dev/tty"), ExecOptions(stdin = Some("FAKE")))
    assert(!tee.ok && tee.stderr.contains("Operation not permitted"), tee.toString)
    for t <- readable do assert(!sh(s": < /dev/$t").ok, t)
    assert(sh("echo ok > /dev/null && echo ok").stdout.trim == "ok", "/dev/null still works")
