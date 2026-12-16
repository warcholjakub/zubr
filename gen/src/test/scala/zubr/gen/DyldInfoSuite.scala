package zubr.gen

/** dyld_info output parsing. Samples copied from real `dyld_info` runs on macOS 26.6 (CLT). */
class DyldInfoSuite extends munit.FunSuite:
  private val fat =
    """/bin/ls [x86_64]:
      |    -linked_dylibs:
      |        attributes     load path
      |                       /usr/lib/libutil.dylib
      |                       /usr/lib/libSystem.B.dylib
      |    -imports:
      |      __DefaultRuneLocale  (from libSystem)
      |      _kill  (from libSystem)
      |/bin/ls [arm64e]:
      |    -linked_dylibs:
      |        attributes     load path
      |         weak-link      /usr/lib/libncurses.5.4.dylib
      |         delay-init     /Library/Application Support/X/libx.dylib
      |                       /usr/lib/libSystem.B.dylib
      |    -rpaths:
      |        @loader_path/../lib
      |    -imports:
      |       0x0004  ___stack_chk_fail  (from libSystem)
      |       0x0001  ____chkstk_darwin [weak-import] (from libSystem)
      |       0x0000  _OBJC_CLASS_$_NSTask  (from Foundation)
      |""".stripMargin

  test("union over arch sections; attributes, paths with spaces, rpaths, hex column"):
    val Right(info) = DyldInfo.parse(fat): @unchecked
    assertEquals(info.dylibs, Set("/usr/lib/libutil.dylib", "/usr/lib/libSystem.B.dylib", "/usr/lib/libncurses.5.4.dylib",
      "/Library/Application Support/X/libx.dylib"))
    assertEquals(info.rpaths, List("@loader_path/../lib"))
    assertEquals(info.imports, Set("__DefaultRuneLocale", "_kill", "___stack_chk_fail", "____chkstk_darwin", "_OBJC_CLASS_$_NSTask"))

  test("unknown lines fail closed (a warning may mean a partial import list)"):
    val warned = fat.replace("    -imports:\n      __Default", "   chained fixups, seg_count does not match number of segments\n    -imports:\n      __Default")
    assert(DyldInfo.parse(warned).isLeft)
    assert(DyldInfo.parse("").isLeft, "no sections at all")
    assert(DyldInfo.parse("dyld_info: '/x' file not found\n").isLeft)

  test("@-path substitution and @rpath candidates"):
    assertEquals(DyldInfo.expand("@loader_path/../lib/libc.dylib", "/opt/b/bin", "/opt/b/bin", Nil),
      List("/opt/b/bin/../lib/libc.dylib"))
    assertEquals(DyldInfo.expand("@rpath/libc.dylib", "/opt/b/lib", "/opt/b/bin", List("@executable_path/../lib", "/x")),
      List("/opt/b/bin/../lib/libc.dylib", "/x/libc.dylib"))
    assertEquals(DyldInfo.expand("/usr/lib/libz.1.dylib", "/a", "/b", Nil), List("/usr/lib/libz.1.dylib"))
