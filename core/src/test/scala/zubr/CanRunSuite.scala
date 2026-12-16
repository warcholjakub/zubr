package zubr

import zubr.testkit.CompileHarness.*

class CanRunSuite extends munit.FunSuite:
  /** Shape of a generated command. Compiled separately, in package zubr, like generated code;
   *  the user snippets below are NOT in package zubr, so they have no package-private access.
   */
  private val rmDef =
    """package zubr
      |object rmX extends Command:
      |  private def target = Exec.target("/bin/rm", "FileWrite")
      |  def apply(args: String*)(using p1: Has[FileWrite]): Result = Exec.run(target, args, ExecOptions.Default, p1, "FileWrite")
      |  given canRun(using p1: Has[FileWrite]): (CanRun[rmX.type]^{p1}) = CanRun.make(target, () => p1.check("FileWrite"))
      |""".stripMargin

  private val need = "def need(c: Command)(using r: CanRun[c.type]^): Unit = ()"

  private def user(body: String) = compile(s"import zubr.*\n$need\n$body", extra = List(rmDef))

  test("CanRun given is found in the command object's implicit scope when permissions are granted"):
    val r = user("def f(): Unit = Caps.grant[FileWrite] { need(rmX) }")
    assert(r.ok, r.errors)

  test("CanRun given with a missing permission is rejected with the class-level message"):
    val r = user("def f(): Unit = Caps.grant[FileRead] { need(rmX) }")
    assert(!r.ok)
    assert(r.errors.exists(e => e.contains("zubr.rmX.type cannot be passed here") && e.contains("Has[zubr.FileWrite]")), r.errors)

  test("CanRun given is not available outside a grant"):
    val r = user("def f(): Unit = need(rmX)")
    assert(!r.ok)
    assert(r.errors.exists(_.contains("zubr.rmX.type cannot be passed here")), r.errors)

  test("CanRun cannot be forged by subclassing"):
    val r = compile("import zubr.*\nval x = new CanRun[Int] { }")
    assert(!r.ok)
    assert(r.errors.exists(_.contains("sealed")), r.errors)

  test("CanRun.make is not accessible outside package zubr"):
    val r = compile("import zubr.*\nval x = CanRun.make[Int](null, () => ())")
    assert(!r.ok)
    assert(r.errors.exists(_.contains("can only be accessed from package zubr")), r.errors)

  test("cc rejects leaking a CanRun out of its grant"):
    val r = user("""def keep(c: Command)(using r: CanRun[c.type]^): CanRun[c.type]^{r} = r
                   |def f() = Caps.grant[FileWrite] { keep(rmX) }""".stripMargin)
    assert(!r.ok)
    assert(r.errors.exists(_.contains("outlives its scope")), r.errors)

  test("check() runs the captured liveness check"):
    var checked = 0
    val c = CanRun.make[Int](Exec.target("/bin/x", "FileRead"), () => checked += 1)
    c.check()
    assertEquals((c.target, checked), (Exec.target("/bin/x", "FileRead"), 1))
