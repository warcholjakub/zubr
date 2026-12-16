package zubr

class RootCheckSuite extends munit.FunSuite:
  test("uid 0 is refused"):
    val e = intercept[SecurityException](RootCheck.ensureNotRoot(uid = 0L))
    assert(e.getMessage.contains("root"), e.getMessage)

  test("an ordinary uid passes"):
    RootCheck.ensureNotRoot(uid = 501L)

  test("the effective uid is read from the OS (equals the real uid in this non-setuid test JVM)"):
    assertEquals(RootCheck.currentEuid(), new com.sun.security.auth.module.UnixSystem().getUid)

  test("the test process itself is not root"):
    RootCheck.ensureNotRoot()
