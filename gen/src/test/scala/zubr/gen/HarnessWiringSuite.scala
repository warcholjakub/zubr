package zubr.gen

import zubr.testkit.{CompileHarness, Engine}

/** gen will add compile-or-fail tests of generated code: the agent engine must be wired here too. */
class HarnessWiringSuite extends munit.FunSuite:
  test("gen tests can compile with the agent compiler against core"):
    val r = CompileHarness.compile("import zubr.*\ndef f(using Has[FileRead]): Unit = ()", engine = Engine.agent)
    assert(r.ok, r.errors)

  test("temp files go under target/test-tmp, not the system temp dir"):
    assert(System.getProperty("java.io.tmpdir").endsWith("test-tmp"), System.getProperty("java.io.tmpdir"))
