package zubr

class ApprovalsSuite extends munit.FunSuite:
  override def beforeEach(context: BeforeEach): Unit = Approvals.resetForTests()

  test("without an approver every request is denied"):
    val e = intercept[SecurityException](Agent.requestPermissions[FileRead]("x") { () })
    assert(e.getMessage.contains("no approver installed"), e.getMessage)

  test("approver sees permission names and reason; Allow runs the body with the grant"):
    var seen = ""
    Approvals.install { (names, reason) => seen = s"${names.mkString("&")}:$reason"; Decision.Allow }
    val r = Agent.requestPermissions[FileRead & NetAccess]("why") { summon[Has[NetAccess]].check("NetAccess"); 42 }
    assertEquals((seen, r), ("FileRead&NetAccess:why", 42))

  test("Deny: the reason reaches the caller and the body does not run"):
    Approvals.install((_, _) => Decision.Deny("not today"))
    var ran = false
    val e = intercept[SecurityException](Agent.requestPermissions[FileWrite]("x") { ran = true })
    assertEquals((e.getMessage, ran), ("zubr: permission FileWrite denied: not today", false))

  test("an approver that throws also denies; its exception reaches the caller unchanged"):
    Approvals.install((_, _) => throw SecurityException("waiting for the user"))
    var ran = false
    val e = intercept[SecurityException](Agent.requestPermissions[FileWrite]("x") { ran = true })
    assertEquals((e.getMessage, ran), ("waiting for the user", false))

  test("an approver returning null denies with a clear message, not a MatchError"):
    Approvals.install((_, _) => null.asInstanceOf[Decision])
    var ran = false
    val e = intercept[SecurityException](Agent.requestPermissions[FileWrite]("x") { ran = true })
    assert(e.getMessage.contains("approver returned null"), e.getMessage)
    assert(!ran)

  test("approver can be installed only once"):
    Approvals.install((_, _) => Decision.Allow)
    intercept[SecurityException](Approvals.install((_, _) => Decision.Allow))

  test("a permission obtained from an agent request is revoked after the block"):
    Approvals.install((_, _) => Decision.Allow)
    val leaked = Agent.requestPermissions[FileRead]("x") { summon[Has[FileRead]] }
    intercept[IllegalStateException](leaked.check("FileRead"))

  test("cc rejects leaking a permission out of an agent request"):
    val r = zubr.testkit.CompileHarness.compile(
      """import zubr.*
        |def f() = Agent.requestPermissions[FileWrite]("x") { () => summon[Has[FileWrite]] }""".stripMargin)
    assert(!r.ok)
    assert(r.errors.exists(_.contains("outlives its scope")), r.errors)
