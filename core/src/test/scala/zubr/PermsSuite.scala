package zubr

import zubr.testkit.CompileHarness

class PermsSuite extends munit.FunSuite:
  test("Unrestricted implies every permission"):
    val r = CompileHarness.compile(
      """import zubr.*
        |def f(h: Has[Unrestricted]): (Has[FileRead], Has[FileWrite], Has[NetAccess], Has[ProcessControl], Has[DesktopRead], Has[DesktopWrite]) =
        |  (h, h, h, h, h, h)""".stripMargin,
      flags = Nil)
    assert(r.ok, r.errors)

  test("FileWrite does not imply FileRead"):
    val r = CompileHarness.compile("import zubr.*\ndef f(h: Has[FileWrite]): Has[FileRead] = h", flags = Nil)
    assert(!r.ok)
    assert(r.errors.exists(_.contains("Has[zubr.FileRead]")), r.errors)

  test("no other implications between permissions"):
    val perms = List("FileRead", "FileWrite", "NetAccess", "ProcessControl", "DesktopRead", "DesktopWrite")
    for a <- perms; b <- perms if a != b do
      val r = CompileHarness.compile(s"import zubr.*\ndef f(h: Has[$a]): Has[$b] = h", flags = Nil)
      assert(!r.ok, s"$a must not imply $b")
      assert(r.errors.exists(_.contains(s"Required: zubr.Has[zubr.$b]")), r.errors)

  test("Has cannot be forged"):
    val r = CompileHarness.compile("import zubr.*\nval h = new Has[FileRead] { }", flags = Nil)
    assert(!r.ok)
    assert(r.errors.exists(_.contains("sealed")), r.errors)

  test("permission markers cannot be extended outside the library"):
    val r = CompileHarness.compile("import zubr.*\ntrait Mine extends FileRead", flags = Nil)
    assert(!r.ok)
    assert(r.errors.exists(_.contains("sealed")), r.errors)

  test("Result is plain data"):
    val r = Result(0, "out", "")
    assert(r.ok)
    assert(!Result(1, "", "err").ok)

  test("PermNames: single permission"):
    assertEquals(PermNames.of[FileWrite], List("FileWrite"))

  test("PermNames decomposes intersections, sorted and deduplicated"):
    assertEquals(PermNames.of[NetAccess & FileRead & NetAccess], List("FileRead", "NetAccess"))

  // Anything but the 7 permissions or their intersections must be rejected, otherwise the
  // approver is shown "Nothing"/"P" while the body gets evidence usable as Has[Unrestricted].
  private val notAPermission = List(
    "Nothing"   -> "def h(): Unit = Agent.requestPermissions[Nothing](\"x\") { () }",
    "type param" -> "def h[P <: Perm](): Unit = Agent.requestPermissions[P](\"x\") { () }",
    "opaque"    -> "object O { opaque type RO <: Unrestricted = Unrestricted }\ndef h(): Unit = Agent.requestPermissions[O.RO](\"x\") { () }",
    "member"    -> "trait Policy { type RO <: Unrestricted }\ndef h(p: Policy): Unit = Agent.requestPermissions[p.RO](\"x\") { () }",
    "union"     -> "def h(): Unit = Agent.requestPermissions[FileRead | NetAccess](\"x\") { () }",
    "grant Nothing" -> "def h(): Unit = Caps.grant[Nothing] { () }",
    "grant type param" -> "def h[P <: Perm](): Unit = Caps.grant[P] { () }"
  )
  for (name, code) <- notAPermission do
    test(s"only concrete permissions can be requested or granted: $name"):
      val r = CompileHarness.compile(s"import zubr.*\n$code")
      assert(!r.ok, s"$name compiled")
      assert(r.errors.exists(_.contains("is not a permission")), r.errors)

  // A missing type argument used to give "`zubr.Perm @scala.caps.internal.inferred` is not a permission".
  for (name, code) <- List(
      "request" -> "def h(): Unit = Agent.requestPermissions(\"x\") { () }",
      "grant"   -> "def h(): Unit = Caps.grant { () }",
      "Perm"    -> "def h(): Unit = Caps.grant[Perm] { () }")
  do
    test(s"a missing or too general permission says to write it explicitly: $name"):
      val r = CompileHarness.compile(s"import zubr.*\n$code")
      assert(!r.ok, s"$name compiled")
      assert(r.errors.exists(e => e.contains("write the permission explicitly") && !e.contains("@")), r.errors)

  test("type aliases of real permissions are accepted and named by the permission"):
    val r = CompileHarness.compile(
      "import zubr.*\ntype RW = FileRead & FileWrite\ndef h(): Unit = Caps.grant[RW] { () }")
    assert(r.ok, r.errors)
    assertEquals(PermNames.of[FileRead & FileWrite], List("FileRead", "FileWrite"))
