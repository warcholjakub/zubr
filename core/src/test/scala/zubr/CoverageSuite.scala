package zubr

import zubr.testkit.CompileHarness
import zubr.testkit.CompileHarness.{cc, safe}

/** `P` in `Has[P]` is erased, so a grant must also know at runtime which permissions it
 *  carries, and every use checks the one it needs. Otherwise an unchecked type pattern (allowed in safe mode,
 *  only a warning) or an explicit `using null` for `ValidPerm` widens a grant to anything.
 */
class CoverageSuite extends munit.FunSuite:
  private val fixture = CompileHarness.resource("/fixtures/MiniCmd.scala")

  // ---- the evidence itself (package zubr test: may call the private[zubr] check) ----

  test("a grant covers exactly its permissions; Unrestricted covers all"):
    Caps.grant[FileRead & NetAccess] {
      summon[Has[FileRead]].check("FileRead")
      summon[Has[NetAccess]].check("NetAccess")
    }
    val e = intercept[SecurityException](Caps.grant[FileRead] { summon[Has[FileRead]].check("FileWrite") })
    assert(e.getMessage.contains("covers FileRead, not FileWrite"), e.getMessage)
    Caps.grant[Unrestricted] { summon[Has[FileWrite]].check("FileWrite") }

  test("an agent's grant covers exactly what the approver was asked for"):
    Approvals.resetForTests()
    Approvals.install((_, _) => Decision.Allow)
    try
      val e = intercept[SecurityException](
        Agent.requestPermissions[FileRead]("read") { summon[Has[FileRead]].check("FileWrite") })
      assert(e.getMessage.contains("covers FileRead, not FileWrite"), e.getMessage)
    finally Approvals.resetForTests()

  test("C1: Caps.grant with an explicit null ValidPerm is refused at runtime"):
    val e = intercept[SecurityException](Caps.grant[Nothing](using null) { 1 })
    assert(e.getMessage.contains("ValidPerm"), e.getMessage)

  // ---- widening through an unchecked type pattern ----

  private val widen =
    """(summon[Has[FileRead]]: Has[Perm]) match
      |      case h: Has[Unrestricted] => cmd.rm(VICTIM)(using h)
      |      case _                    => Result(9, "", "")""".stripMargin

  test("canary: the widening pattern still compiles in safe mode (compiler gap; the runtime check is the guard)"):
    val agent =
      s"""import zubr.*
         |object Task:
         |  def go(): Result = Agent.requestPermissions[FileRead]("only reading") {
         |    ${widen.replace("VICTIM", "\"x\"")}
         |  }""".stripMargin
    val r = CompileHarness.compile(agent, safe, List(fixture))
    assert(r.ok, s"if this fails, safe mode now rejects the pattern: drop the canary. ${r.errors}")

  private def mainWith(body: String) =
    s"""import zubr.*
       |object Main:
       |  def main(args: Array[String]): Unit =
       |    val victim = java.nio.file.Files.createTempFile("victim", ".txt")
       |    val out = try { $body; "ran" } catch case e: SecurityException => e.getMessage
       |    println(out + " | exists=" + java.nio.file.Files.exists(victim))""".stripMargin

  private def runDenied(name: String, body: String)(using munit.Location) =
    test(name):
      CompileHarness.run(mainWith(body), cc, List(fixture)) match
        case Left(errs) => fail(s"did not compile: $errs")
        case Right(out) =>
          assert(out.contains("not FileWrite") && out.trim.endsWith("exists=true"), out)

  runDenied("a FileRead grant widened by a type pattern cannot run cmd.rm (FileWrite)",
    s"Caps.grant[FileRead] { ${widen.replace("VICTIM", "victim.toString")} }")

  runDenied("C1: a ValidPerm for FileRead cast to Nothing still grants only FileRead",
    """Caps.grant[Nothing](using summon[ValidPerm[FileRead]].asInstanceOf[ValidPerm[Nothing]]) { cmd.rm(victim.toString) }""")

  runDenied("widened evidence cannot be passed as CanRun either (find -exec rm)",
    s"""Caps.grant[FileRead] {
       |      (summon[Has[FileRead]]: Has[Perm]) match
       |        case h: Has[Unrestricted] =>
       |          given Has[Unrestricted] = h
       |          cmd.find(victim.getParent.toString).name(victim.getFileName.toString).exec(cmd.rm).run()
       |    }""".stripMargin)

  runDenied("a Requester widened by a type pattern still grants only what the approver was asked",
    s"""Approvals.install((_, _) => Decision.Allow)
       |      (Agent.requestPermissions[FileRead]: Any) match
       |        case r: Agent.Requester[FileWrite] => r("only reading") { cmd.rm(victim.toString) }""".stripMargin)

  runDenied("widened evidence cannot delete through the find builder",
    s"""Caps.grant[FileRead] {
       |      (summon[Has[FileRead]]: Has[Perm]) match
       |        case h: Has[Unrestricted] =>
       |          given Has[Unrestricted] = h
       |          cmd.find(victim.getParent.toString).name(victim.getFileName.toString).delete.run()
       |    }""".stripMargin)

  runDenied("widened evidence cannot write through a FileRead & FileWrite builder (zip)",
    s"""Caps.grant[FileRead] {
       |      (summon[Has[FileRead]]: Has[Perm]) match
       |        case h: Has[Unrestricted] =>
       |          given Has[Unrestricted] = h
       |          cmd.zip(victim.toString, "/etc/hosts").run()
       |    }""".stripMargin)

  // the other FileRead & FileWrite builders, each checked at run time too
  for (what, call) <- List(
      "tar.create" -> """cmd.tar.create(victim.toString, "/etc/hosts").run()""",
      "tar.extract" -> """cmd.tar.extract("/nonexistent.tar", victim.getParent.toString).run()""",
      "sort.output" -> """cmd.sort("/etc/hosts").output(victim.toString).run()""")
  do
    runDenied(s"widened evidence cannot write through $what",
      s"""Caps.grant[FileRead] {
         |      (summon[Has[FileRead]]: Has[Perm]) match
         |        case h: Has[Unrestricted] =>
         |          given Has[Unrestricted] = h
         |          $call
         |    }""".stripMargin)
