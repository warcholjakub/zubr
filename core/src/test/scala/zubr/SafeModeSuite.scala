package zubr

import zubr.testkit.CompileHarness

/** What agent code (compiled with -language:experimental.safe, as in TACIT) can and cannot reach. */
class SafeModeSuite extends munit.FunSuite:
  private val fixture = CompileHarness.resource("/fixtures/MiniCmd.scala")

  private def agent(body: String) =
    s"""import zubr.*
       |object Task:
       |  def go(): Unit =
       |    $body""".stripMargin

  test("agent code may request permissions and run commands and builders"):
    val r = CompileHarness.compile(
      agent("""Agent.requestPermissions[FileRead & FileWrite]("clean tmp") {
              |      cmd.rm("/tmp/x")
              |      cmd.find("/tmp").name("*.tmp").exec(cmd.rm).run()
              |    }""".stripMargin),
      CompileHarness.safe, List(fixture))
    assert(r.ok, r.errors)

  // (forbidden call, symbol named in the error)
  private val forbidden = List(
    """Caps.grant[FileRead] { () }"""                  -> "in object Caps",
    """Approvals.install((_, _) => Decision.Allow)""" -> "method install in object Approvals",
    """Exec.installWorkingDir("/")"""                 -> "method installWorkingDir in object Exec",
    """Exec.installPathRules(Nil, Nil)"""             -> "method installPathRules in object Exec",
    """new java.lang.ProcessBuilder("id").start()"""   -> "class ProcessBuilder"
  )
  // Exec.run is package-private (inaccessible in any mode): see ExecSuite.

  for (call, symbol) <- forbidden do
    test(s"safe mode rejects: $call"):
      val r = CompileHarness.compile(agent(call), CompileHarness.safe, List(fixture))
      assert(!r.ok, s"$call compiled in safe mode")
      assert(r.errors.exists(e => e.contains(symbol) && e.contains("safe code")), r.errors)

  test("the same calls compile outside safe mode (control)"):
    for (call, _) <- forbidden.take(2) do
      val r = CompileHarness.compile(agent(call), CompileHarness.cc, List(fixture))
      assert(r.ok, s"$call: ${r.errors}")

  // Code that declares `package zubr` must not mint a Requester with names that differ from P.
  test("safe mode: a Requester cannot be forged from package zubr (approver would see the wrong names)"):
    val forge =
      """package zubr
        |object Forge:
        |  def f(): Unit = new Agent.Requester[Unrestricted](List("FileRead"))("just reading") { () }""".stripMargin
    val r = CompileHarness.compile(forge, CompileHarness.safe, List(fixture))
    assert(!r.ok, "forged Requester compiled in safe mode")
    assert(r.errors.exists(_.contains("can only be accessed from object Agent")), r.errors)

  test("a Requester cannot be forged from package zubr outside safe mode either"):
    val forge =
      """package zubr
        |object Forge:
        |  def f(): Unit = new Agent.Requester[Unrestricted](List("FileRead"))("just reading") { () }""".stripMargin
    val r = CompileHarness.compile(forge, CompileHarness.cc, List(fixture))
    assert(!r.ok, "forged Requester compiled")
    assert(r.errors.exists(_.contains("can only be accessed from object Agent")), r.errors)

  test("agent code can set ExecOptions: a given in scope, passed explicitly, copied"):
    val r = CompileHarness.compile(
      agent("""val slow = ExecOptions(timeoutMs = 300_000, cwd = Some("/tmp"))
              |    Agent.requestPermissions[FileRead & FileWrite]("sort a list") {
              |      given ExecOptions = slow.copy(stdin = Some("b\na\n"))
              |      cmd.sort().run()
              |      cmd.rm("/tmp/x")(using summon[Has[FileWrite]], ExecOptions.Default)
              |      cmd.find("/tmp").files.run()
              |    }""".stripMargin),
      CompileHarness.safe, List(fixture))
    assert(r.ok, r.errors)

  test("agent code can construct and pattern-match Result"):
    val r = CompileHarness.compile(
      agent("""val x = Result(0, "out", "")
              |    val s: String = x match { case Result(code, out, _) => code.toString + out }""".stripMargin),
      CompileHarness.safe, List(fixture))
    assert(r.ok, r.errors)

  // ---- known static gaps: canaries that COMPILE today (the runtime check catches them, GrantSuite); if one
  // starts failing, the compiler closed the gap, so update the Caps doc comment.
  private val knownGaps = List(
    "LazyList" ->
      """def leak(): LazyList[Int] =
        |    Agent.requestPermissions[FileWrite]("x") { LazyList.continually(0).map(_ => cmd.rm("/tmp/zubr-x").exitCode) }""".stripMargin
  )
  for (name, code) <- knownGaps do
    test(s"KNOWN GAP (runtime-checked): $name leaks a grant past the compiler in safe mode"):
      val r = CompileHarness.compile(s"import zubr.*\nobject Task:\n  $code", CompileHarness.safe, List(fixture))
      assert(r.ok, s"gap closed? update docs. ${r.errors}")

  // caps.unsafe is banned in safe mode (Scala docs, point 2). 3.9.0 wrongly accepts it; 3.10.0 and the agent's
  // nightly reject it (verified 2026-11-05). Agents are compiled with the nightly, so this is not a gap for them.
  test("safe mode rejects caps.unsafe.unsafeAssumePure on the agent compiler (3.9.0 bug: accepted)"):
    val code =
      """import zubr.*
        |object Task:
        |  def leak(): () -> Int =
        |    import caps.unsafe.unsafeAssumePure
        |    Agent.requestPermissions[FileWrite]("x") { (() => cmd.rm("/tmp/zubr-x").exitCode).unsafeAssumePure }""".stripMargin
    val r = CompileHarness.compile(code, CompileHarness.safe, List(fixture))
    if zubr.testkit.Engine.target == zubr.testkit.Engine.Host then assert(r.ok, "3.9.0 started rejecting it: update this test")
    else
      assert(!r.ok, "agent compiler accepts caps.unsafe in safe mode")
      assert(r.errors.exists(_.contains("Cannot refer to object unsafe in package scala.caps")), r.errors)
