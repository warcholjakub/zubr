package zubr

import java.nio.file.{Files, Path}

/** The kernel enforces what a command's permissions promise: each derived rule as a denial plus a positive control
 *  (the same command with the permission), under the library default.
 */
class DerivedSandboxSuite extends munit.FunSuite:
  override def beforeEach(c: BeforeEach): Unit = Sandbox.resetForTests()
  override def afterEach(c: AfterEach): Unit   = Sandbox.resetForTests()

  /** Skips the test where there is no sandbox-exec. */
  private def mac(): Unit = assume(Exec.sandboxAvailable, "needs macOS sandbox-exec")

  /** @return a fresh temp directory, by its real path */
  private def tmp(): Path = Files.createTempDirectory("zubr-derived").toRealPath()

  /** @param t    the command
   *  @param args its arguments
   *  @return its result (20 s limit)
   */
  private def run(t: Exec.Target, args: String*): Result = Exec.run(t, args, ExecOptions(timeoutMs = 20_000))

  private val noRules = Sandbox.Rules("", Nil, host = false)

  /** @param t the command
   *  @param r the JVM's rules
   *  @return the profile and params the command gets under `r`
   */
  private def profile(t: Exec.Target, r: Sandbox.Rules = noRules): (String, List[(String, String)]) = Sandbox.forCommand(r, t)

  // ---- the profile (any platform) ----

  test("without any permission: exec limited to the binary (as given and resolved), no network, no writes, no signals"):
    val (p, params) = profile(Exec.target("/usr/bin/tar"))
    for rule <- List("(deny process-exec*)", Sandbox.noNetwork, Sandbox.noWrites) ++ Sandbox.noSignals do
      assert(p.contains(rule), s"$rule in\n$p")
    assertEquals(params.map(_._2).toSet, Set("/usr/bin/tar", Path.of("/usr/bin/tar").toRealPath().toString))
    for (k, _) <- params do assert(p.contains(s"""(literal (param "$k"))"""), s"$k in\n$p")

  test("each permission lifts exactly its rule; Unrestricted lifts all"):
    def rulesOf(perms: String*) =
      val (p, _) = profile(Exec.target("/bin/echo", perms*))
      List("exec" -> "(deny process-exec*)", "net" -> Sandbox.noNetwork, "write" -> Sandbox.noWrites,
        "signal" -> Sandbox.noSignals.head).collect { case (n, r) if p.contains(r) => n }
    assertEquals(rulesOf(), List("exec", "net", "write", "signal"))
    assertEquals(rulesOf("NetAccess"), List("exec", "write", "signal"))
    assertEquals(rulesOf("FileWrite"), List("exec", "net", "signal"))
    assertEquals(rulesOf("ProcessControl"), List("exec", "net", "write"))
    assertEquals(rulesOf("FileRead", "DesktopRead", "DesktopWrite"), List("exec", "net", "write", "signal"))
    assertEquals(rulesOf("Unrestricted"), Nil)

  test("fixed helpers may be exec'd too; without the exec limit there is no exec rule, the others stay"):
    val (p, params) = profile(Exec.target("/bin/mv", "FileRead", "FileWrite").spawning("/bin/cp", "/bin/rm"))
    assert(params.map(_._2).toSet.subsetOf(Set("/bin/mv", "/bin/cp", "/bin/rm")) && params.size == 3, params)
    val (q, qp) = profile(Exec.target("/usr/bin/which", "FileRead").withoutExecLimit)
    assert(!q.contains("process-exec") && qp.isEmpty, q)
    assert(q.contains(Sandbox.noWrites) && q.contains(Sandbox.noNetwork), q)

  test("precedence: the exec limit's allow comes before the JVM's denies (a classified binary stays denied)"):
    val host = Sandbox.rules(List("/opt/secret-tools"), Nil, Nil, host = true)
    val (p, _) = profile(Exec.target("/bin/echo", "FileRead"), host)
    val allowExec = p.indexOf("(allow process-exec")
    assert(allowExec >= 0 && allowExec < p.indexOf("(deny file-read* file-write* process-exec*"), p)

  test("precedence: a filtered allow beats an unfiltered deny in any order, so the only allows of a denied operation are the intended ones"):
    val d = tmp().toString
    val perms = List("FileRead", "FileWrite", "NetAccess", "ProcessControl")
    for
      r      <- List(Sandbox.rules(List("/opt/secret-tools"), List(".git"), List(d), host = true),
                  Sandbox.rules(List(".ssh"), Nil, List(d), host = false))
      subset <- perms.toSet.subsets()
    do
      val t = Exec.target("/usr/bin/curl", subset.toSeq*).spawning("/bin/cat")
      val (p, _) = profile(t, r)
      val allows = p.linesIterator.filter(_.startsWith("(allow")).toList
      def allowsOf(op: String) = allows.filter(_.startsWith(s"(allow $op"))
      if !subset("NetAccess") then assertEquals(allowsOf("network"), Nil, s"$subset host=${r.host}:\n$p")
      if !subset("ProcessControl") then
        assertEquals(allowsOf("signal"), List("(allow signal (target self))", "(allow signal (target children))"), p)
      assertEquals(allowsOf("process-exec").size, 1, p)
      assert(allowsOf("file").isEmpty, s"writes and reads are only ever denied:\n$p")
    val (net, _) = profile(Exec.target("/bin/echo", "NetAccess"), Sandbox.rules(Nil, Nil, Nil, host = true))
    assert(net.contains(Sandbox.noUnixSockets) && !net.contains(Sandbox.noNetwork), "with NetAccess: the resolver, no other socket")

  test("the JVM's params come first, the command's are appended; keys never clash"):
    val d = tmp()
    val r = Sandbox.rules(Nil, Nil, List(d.toString), host = false)
    val (_, params) = profile(Exec.target("/bin/echo"), r)
    assertEquals(params.take(r.params.size), r.params)
    assertEquals(params.map(_._1).distinct.size, params.size)

  // ---- at run time (macOS) ----

  test("exec: without Unrestricted a command runs only its own binary and its declared helpers"):
    mac()
    val env = Exec.target("/usr/bin/env", "FileRead")
    val denied = run(env, "/bin/echo", "hi")
    assert(!denied.ok && !denied.stdout.contains("hi"), denied.toString)
    assertEquals(run(env.spawning("/bin/echo"), "/bin/echo", "hi").stdout, "hi\n", "a declared helper runs")
    assertEquals(run(Exec.target("/usr/bin/env", "Unrestricted"), "/bin/echo", "hi").stdout, "hi\n")

  test("exec: a binary reached through a symlink is allowed at its real path (tar -> bsdtar)"):
    mac()
    assume(Path.of("/usr/bin/tar").toRealPath().toString != "/usr/bin/tar", "tar is not a symlink here")
    assert(run(Exec.target("/usr/bin/tar", "FileRead"), "--version").ok)

  test("which/test -x need the kernel's view of other binaries: the exec limit answers no, so they run without it"):
    mac()
    val limited = run(Exec.target("/usr/bin/which", "FileRead"), "ls")
    assert(!limited.ok, s"with the limit `which ls` finds nothing: $limited")
    assertEquals(run(Exec.target("/usr/bin/which", "FileRead").withoutExecLimit, "ls").stdout.trim, "/bin/ls")
    assert(run(Exec.target("/bin/test", "FileRead").withoutExecLimit, "-x", "/bin/ls").ok)

  test("network: without NetAccess no connection, not even to localhost; with it, one"):
    mac()
    val server = java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress)
    try
      val url  = s"http://127.0.0.1:${server.getLocalPort}/"
      val args = List("-sS", "--max-time", "1", url)
      assertEquals(run(Exec.target("/usr/bin/curl", "FileRead"), args*).exitCode, 7, "could not connect")
      assertEquals(run(Exec.target("/usr/bin/curl", "FileRead", "NetAccess"), args*).exitCode, 28, "connected, then timed out")
    finally server.close()

  test("network: without NetAccess not even the resolver's socket, which host rules otherwise leave open"):
    mac()
    Exec.installPathRules(Nil, Nil)
    val args = List("-sS", "--max-time", "1", "--unix-socket", "/private/var/run/mDNSResponder", "http://x/")
    assertEquals(run(Exec.target("/usr/bin/curl", "FileRead"), args*).exitCode, 7)
    assertNotEquals(run(Exec.target("/usr/bin/curl", "FileRead", "NetAccess"), args*).exitCode, 7, "the resolver is reachable with NetAccess")

  test("writes: without FileWrite nothing but the standard streams and /dev/null; with it, files"):
    mac()
    val d = tmp(); val f = d.resolve("f")
    val tee = Exec.target("/usr/bin/tee", "FileRead")
    val denied = Exec.run(tee, Seq(f.toString), ExecOptions(stdin = Some("x")))
    assert(!denied.ok && denied.stderr.contains("Operation not permitted") && !Files.exists(f), denied.toString)
    assertEquals(Exec.run(tee, Seq("/dev/stdout", "/dev/null"), ExecOptions(stdin = Some("x"))).stdout, "xx", "std streams")
    assert(Exec.run(tee.requiring("FileWrite"), Seq(f.toString), ExecOptions(stdin = Some("x"))).ok)
    assertEquals(Files.readString(f), "x")

  test("the profile follows the command, not the grant: a FileRead command inside an Unrestricted grant still cannot write"):
    mac()
    val f = tmp().resolve("f")
    Caps.grant[Unrestricted] {
      val r = Exec.run(Exec.target("/usr/bin/touch", "FileRead"), Seq(f.toString), ExecOptions.Default, summon[Has[FileRead]], "FileRead")
      assert(!r.ok && !Files.exists(f), r.toString)
    }

  test("signals: without ProcessControl only to itself and its children; with it, to others"):
    mac()
    val victim = ProcessBuilder("/bin/sleep", "30").start()
    try
      val kill = Exec.target("/bin/kill", "FileRead")
      val denied = run(kill, "-TERM", victim.pid.toString)
      assert(!denied.ok && victim.isAlive, denied.toString)
      val own = run(Exec.target("/bin/sh", "FileRead").withoutExecLimit, "-c", "/bin/sleep 30 & kill $!; wait $!; echo rc=$?")
      assertEquals(own.stdout.trim, "rc=143", s"its own child: $own")
      assert(run(kill.requiring("ProcessControl"), "-TERM", victim.pid.toString).ok)
      assert(victim.waitFor(5, java.util.concurrent.TimeUnit.SECONDS), "killed with ProcessControl")
    finally victim.destroyForcibly()

  // ---- setuid ----

  test("setuid/setgid binaries never start in a sandbox: refused up front, saying how to opt out"):
    val sugid = List("/usr/bin/write", "/bin/ps", "/usr/bin/top").find(p =>
      scala.util.Try(Files.getAttribute(Path.of(p), "unix:mode").asInstanceOf[Int] & 0xC00).getOrElse(0) != 0)
    assume(sugid.isDefined, "no setuid/setgid binary to test with")
    val p = sugid.get
    val e = intercept[SecurityException](Sandbox.refuseSetuid(Exec.target(p), host = false))
    assert(e.getMessage.contains("setuid/setgid") && e.getMessage.contains("--no-sandbox"), e.getMessage)
    val h = intercept[SecurityException](Sandbox.refuseSetuid(Exec.target(p), host = true))
    assert(!h.getMessage.contains("--no-sandbox"), "no opt-out under host rules: " + h.getMessage)
    intercept[SecurityException](Sandbox.refuseSetuid(Exec.target("/bin/echo").spawning(p), host = false)) // a helper too
    Sandbox.refuseSetuid(Exec.target("/bin/echo"), host = false) // an ordinary binary passes
    mac()
    intercept[SecurityException](run(Exec.target(p, "Unrestricted"), "-h"))
    Sandbox.resetForTests()
    Sandbox.off()
    run(Exec.target(p, "Unrestricted"), "-h") // starts (its exit code does not matter)

  // ---- the self-test ----

  /** A sandbox-exec stand-in that ignores its profile: what a macOS update could silently turn the real one into. */
  private def ignoringSandbox(): String =
    val f = tmp().resolve("sandbox-exec")
    Files.writeString(f, "#!/bin/sh\nwhile [ $# -gt 0 ]; do case \"$1\" in -D|-p) shift 2;; *) break;; esac; done\nexec \"$@\"\n")
    f.toFile.setExecutable(true)
    f.toString

  test("self-test: the real sandbox enforces; one that ignores its profile or cannot run is caught"):
    mac()
    assertEquals(Sandbox.selfTest(Sandbox.Exe), Sandbox.Probe.Enforced)
    assertEquals(Sandbox.selfTest(ignoringSandbox()), Sandbox.Probe.NotEnforced("a denied write succeeded"))
    assert(Sandbox.selfTest("/nonexistent/sandbox-exec").isInstanceOf[Sandbox.Probe.NotRun])

  // ---- the /System/Volumes/Data firmlink ----

  test("self-test: a temp dir spelled through the /System/Volumes/Data firmlink still finds the sandbox enforcing"):
    mac()
    val long = Path.of("/System/Volumes/Data" + Path.of(sys.props("java.io.tmpdir")).toRealPath())
    assume(Files.isDirectory(long), "no firmlink spelling of the temp dir here")
    assertEquals(Sandbox.selfTest(Sandbox.Exe, long), Sandbox.Probe.Enforced)

  test("self-test: the denied write is named by both spellings, so it holds whichever one Seatbelt matches"):
    // a temp dir under a symlink into the Data volume (Seatbelt matches its long spelling) needs root: check the
    // probe's arguments with a stand-in that records them and runs the real sandbox-exec
    mac()
    val dir = tmp()
    val rec = dir.resolve("sandbox-exec")
    Files.writeString(rec, s"#!/bin/sh\nprintf '%s\\n' \"$$@\" > '${dir.resolve("argv")}'\nexec ${Sandbox.Exe} \"$$@\"\n")
    rec.toFile.setExecutable(true)
    val long = Path.of("/System/Volumes/Data" + Path.of(sys.props("java.io.tmpdir")).toRealPath())
    assume(Files.isDirectory(long), "no firmlink spelling of the temp dir here")
    assertEquals(Sandbox.selfTest(rec.toString, long), Sandbox.Probe.Enforced)
    val denied = Files.readString(dir.resolve("argv")).linesIterator.toList.sliding(2)
      .collect { case List("-D", kv) => kv.split("=", 2)(1) }.toList
    assert(denied.forall(_.endsWith("/denied")) && denied.exists(_.startsWith("/System/Volumes/Data/")) &&
      denied.exists(!_.startsWith("/System/Volumes/Data/")), denied)

  test("exec limit: a binary named through the firmlink is allowed by its short spelling too, only if it is the same file"):
    val f    = Files.writeString(tmp().resolve("x"), "")
    val long = "/System/Volumes/Data" + f
    assume(Files.exists(Path.of(long)), "no firmlink spelling of the temp dir here")
    val (_, params) = profile(Exec.target(long, "FileRead"))
    assert(params.map(_._2).contains(f.toString), params)
    val (_, none) = profile(Exec.target("/System/Volumes/Data/zubr-no-such-dir/x", "FileRead"))
    assert(!none.map(_._2).contains("/zubr-no-such-dir/x"), s"not the same file, not allowed: $none")

  test("exec limit: a Mach-O binary named through the firmlink runs (the JDK's java, always on the Data volume)"):
    mac()
    val java = Path.of(sys.props("java.home"), "bin", "java").toRealPath()
    val long = "/System/Volumes/Data" + java
    assume(Files.isExecutable(Path.of(long)), "no firmlink spelling of java.home here")
    val r = run(Exec.target(long, "FileRead"), "-XX:-UsePerfData", "-version")
    assert(r.ok, r.toString)

  test("self-test: a sandbox that does not enforce refuses every command for good; one that could not run, only that one"):
    mac()
    try
      Sandbox.setProbeForTests(None)
      val e = intercept[SecurityException](Sandbox.ensureEnforced("/nonexistent/sandbox-exec"))
      assert(e.getMessage.contains("could not check"), e.getMessage)
      assertEquals(Sandbox.probeForTests, None, "not remembered: the next command tries again")
      intercept[SecurityException](Sandbox.ensureEnforced(ignoringSandbox()))
      val again = intercept[SecurityException](run(Exec.target("/bin/echo")))
      assert(again.getMessage.contains("did not enforce"), again.getMessage)
    finally Sandbox.setProbeForTests(None)
    assert(run(Exec.target("/bin/echo"), "ok").ok, "the real sandbox passes the self-test again")
