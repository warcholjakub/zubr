package zubr

import zubr.testkit.CompileHarness.*

/** Caps.grant: scoping, nesting, compile errors for a missing permission, revocation at runtime. */
class GrantSuite extends munit.FunSuite:
  private def inMain(body: String, prelude: String = "") =
    s"""import zubr.*
       |$prelude
       |object Main:
       |  def main(args: Array[String]): Unit =
       |$body""".stripMargin

  private val outlives = "outlives its scope"
  private val stored   = "Has[zubr.FileWrite" // var-assignment leaks are reported as a type mismatch

  // (name, prelude, body, expected message fragment)
  private val leakCases = List(
    ("closure", "", "    val leaked = Caps.grant[FileWrite] { () => summon[Has[FileWrite]] }", outlives),
    ("token", "", "    val t = Caps.grant[FileWrite] { summon[Has[FileWrite]] }", outlives),
    ("local var", "",
      "    var stash: Option[Has[FileWrite]] = None\n    Caps.grant[FileWrite] { stash = Some(summon[Has[FileWrite]]) }", stored),
    ("global var", "object Stash:\n  var w: Option[Has[FileWrite]] = None",
      "    Caps.grant[FileWrite] { Stash.w = Some(summon[Has[FileWrite]]) }", stored),
    ("in a list", "", "    val fs = Caps.grant[FileWrite] { List(() => summon[Has[FileWrite]]) }", outlives),
    ("box field", "class Box(val h: Has[FileWrite])",
      "    val b = Caps.grant[FileWrite] { Box(summon[Has[FileWrite]]) }", outlives)
  )

  for (name, prelude, body, expected) <- leakCases do
    test(s"cc rejects leaking a grant: $name"):
      val r = compile(inMain(body, prelude))
      assert(!r.ok, s"leak '$name' compiled")
      assert(r.errors.exists(_.contains(expected)), r.errors)

  test("using a grant inside its scope, including in a closure, compiles"):
    val r = compile(inMain(
      "    println(Caps.grant[FileRead] { List(1, 2).map(_ => summon[Has[FileRead]].toString.length) })"))
    assert(r.ok, r.errors)

  test("nested grants compose"):
    val r = compile("""import zubr.*
      |def need(using Has[FileRead], Has[FileWrite]) = ()
      |def f() = Caps.grant[FileRead] { Caps.grant[FileWrite] { need } }""".stripMargin)
    assert(r.ok, r.errors)

  test("one grant of an intersection satisfies each requirement"):
    val r = compile("""import zubr.*
      |def need(using Has[FileRead], Has[NetAccess]) = ()
      |def f() = Caps.grant[FileRead & NetAccess] { need }""".stripMargin)
    assert(r.ok, r.errors)

  test("missing permission is a compile error naming it"):
    val r = compile("""import zubr.*
      |def need(using Has[FileWrite]) = ()
      |def f() = Caps.grant[FileRead] { need }""".stripMargin)
    assert(!r.ok)
    assert(r.errors.exists(_.contains("Missing permission zubr.FileWrite")), r.errors)

  test("grant returns the body's value"):
    assertEquals(Caps.grant[FileRead] { 42 }, 42)

  test("without cc, a leaked grant is revoked at runtime"):
    val leaked = Caps.grant[FileRead] { summon[Has[FileRead]] }
    val e = intercept[IllegalStateException](leaked.check("FileRead"))
    assert(e.getMessage.contains("after its grant scope ended"), e.getMessage)

  test("known static gap, runtime backstop: a LazyList that outlives the grant fails when forced"):
    val lazyUse = Caps.grant[FileRead] { LazyList.continually(0).map(_ => summon[Has[FileRead]].check("FileRead")) }
    intercept[IllegalStateException](lazyUse.head)

  // ---- cc-mode static gaps (threads, futures, Any): canaries that COMPILE today; if one starts failing, the
  // compiler closed the gap, so update the Caps doc comment. The runtime tests below back them.
  private val ccGaps = List(
    "Thread" -> "def leak(): Thread = Caps.grant[FileWrite] { Thread(() => println(summon[Has[FileWrite]])) }",
    "Future" -> ("def leak() = Caps.grant[FileWrite] { scala.concurrent.Future(summon[Has[FileWrite]].toString)" +
      "(using scala.concurrent.ExecutionContext.global) }"),
    "var Any" -> "var stash: Any = null\ndef leak(): Unit = Caps.grant[FileWrite] { stash = summon[Has[FileWrite]] }"
  )
  for (name, code) <- ccGaps do
    test(s"KNOWN GAP (runtime-checked): $name leaks a grant past capture checking"):
      val r = compile(s"import zubr.*\n$code")
      assert(r.ok, s"gap closed? update docs. ${r.errors}")

  test("runtime backstop: a thread started in a grant cannot use it after the grant ends"):
    val gate = java.util.concurrent.CountDownLatch(1)
    @volatile var seen: Throwable = null
    val t = Caps.grant[FileRead] {
      val h = summon[Has[FileRead]]
      val t = Thread(() => { gate.await(); try h.check("FileRead") catch case e: Throwable => seen = e })
      t.start(); t
    }
    gate.countDown(); t.join(5000)
    assert(seen.isInstanceOf[IllegalStateException], String.valueOf(seen))

  test("runtime backstop: a Future completing after the grant fails"):
    import scala.concurrent.{Await, Future, ExecutionContext}, scala.concurrent.duration.*
    val gate = java.util.concurrent.CountDownLatch(1)
    val f = Caps.grant[FileRead] {
      val h = summon[Has[FileRead]]
      Future { gate.await(); h.check("FileRead") }(using ExecutionContext.global)
    }
    gate.countDown()
    intercept[IllegalStateException](Await.result(f, 5.seconds))

  test("grant is revoked even if the body throws"):
    var stash: Has[FileRead] | Null = null
    intercept[RuntimeException](Caps.grant[FileRead] { stash = summon[Has[FileRead]]; throw RuntimeException("boom") })
    intercept[IllegalStateException](stash.nn.check("FileRead"))
