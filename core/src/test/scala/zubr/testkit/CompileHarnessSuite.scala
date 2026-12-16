package zubr.testkit

class CompileHarnessSuite extends munit.FunSuite:
  test("compiles valid code"):
    val r = CompileHarness.compile("object A { val x: Int = 1 }")
    assert(r.ok, r.errors)

  test("reports type errors with their message"):
    val r = CompileHarness.compile("object A { val x: Int = \"no\" }")
    assert(!r.ok)
    assert(r.errors.exists(_.contains("Found:")), r.errors)

  test("capture checking is on by default"):
    val r = CompileHarness.compile(
      """class Cap extends caps.SharedCapability
        |def leak(c: Cap^): () -> Unit = () => println(c)""".stripMargin)
    assert(!r.ok, "a pure function type capturing a capability must be rejected under cc")
    assert(r.errors.exists(_.contains("Found:")), r.errors)
    assert(r.errors.exists(_.contains("{c}")), r.errors)

  test("flags are passed through: pure-function syntax parses only with cc"):
    val snippet = "def pure: () -> Unit = () => ()"
    assert(CompileHarness.compile(snippet).ok)
    assert(!CompileHarness.compile(snippet, flags = Nil).ok)

  test("by default, verdicts come from the agent's compiler (capybaraclaw nightly), not the build's 3.9.0"):
    assume(System.getProperty("zubr.test.compiler", "agent") != "host", "run with -Dzubr.test.compiler=host")
    assert(Engine.target.name.contains("NIGHTLY"), Engine.target.name)
    assert(Engine.target.userClasspath.exists(_.contains(System.getProperty("zubr.agent.version"))), Engine.target.userClasspath)

  test("both engines are usable"):
    for e <- List(Engine.Host, Engine.agent) do
      assert(CompileHarness.compile("object A { val x: Int = 1 }", engine = e).ok, e.name)
