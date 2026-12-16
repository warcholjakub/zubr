package zubr.gen

import Req.*

/** Rule tables. Imports are given as dyld_info prints them (leading `_`, `$INODE64` suffixes, ObjC classes). */
class RulesSuite extends munit.FunSuite:
  private def imp(direct: String*)(closure: (String, String)*)(dylibs: String*)(ents: String*) =
    Imports(direct.toSet, closure.toMap, dylibs.toSet, ents.toSet, Nil)
  private val base = Seq("_printf", "_exit", "_malloc", "_free", "_strlen") // >= 5 imports, nothing interesting
  private def reqs(i: Imports, name: String = "tool") = Rules.classify(name, s"/opt/x/$name", i)._1

  test("FileRead is always present; boring tools get only that"):
    assertEquals(reqs(imp(base*)()()()), Set(FileRead))

  test("network, write (incl. ambiguous open: strict mode), process control"):
    assertEquals(reqs(imp((base :+ "_connect")*)()()()), Set(FileRead, NetAccess))
    assertEquals(reqs(imp((base :+ "_unlink")*)()()()), Set(FileRead, FileWrite))
    assertEquals(reqs(imp((base :+ "_open$NOCANCEL")*)()()()), Set(FileRead, FileWrite))
    assertEquals(reqs(imp((base :+ "_kill")*)()()()), Set(FileRead, ProcessControl))
    assertEquals(reqs(imp((base :+ "_OBJC_CLASS_$_NSURLSession")*)()()()), Set(FileRead, NetAccess))

  test("priority and SysV IPC removal are ProcessControl; system notifications and HID properties Unrestricted"):
    for s <- List("_setpriority", "_msgctl", "_semctl", "_shmctl") do
      assertEquals(reqs(imp((base :+ s)*)()()()), Set(FileRead, ProcessControl), s)
    for s <- List("_notify_post", "_IOHIDEventSystemClientSetProperty", "_IOHIDServiceClientSetProperty") do
      assertEquals(reqs(imp((base :+ s)*)()()()), Set(Unrestricted), s)

  test("spawn ⇒ Unrestricted (no Spawn permission), including via a non-OS dylib (tar/libarchive)"):
    for s <- List("_posix_spawnp", "_execve", "_system", "_popen", "_fork", "_LSOpenCFURLRef", "_OBJC_CLASS_$_NSTask",
        "_xcselect_invoke_xcrun") do
      assertEquals(reqs(imp((base :+ s)*)()()()), Set(Unrestricted), s)
    assertEquals(reqs(imp(base*)("_posix_spawnp" -> "/usr/lib/libarchive.2.dylib")()()), Set(Unrestricted))

  test("can't-see triggers ⇒ Unrestricted"):
    val triggers = List(
      "_dlopen", "_syscall", "_Py_Initialize", "_luaL_newstate", "_NSClassFromString", "_xpc_connection_create_mach_service",
      "_AESendMessage", "_SecItemCopyMatching", "_SecKeychainFindGenericPassword", "_CFPreferencesSetValue",
      "_SCPreferencesCommitChanges", "_CGEventPost", "_CGWindowListCreateImage", "_AXUIElementCreateApplication",
      "_OBJC_CLASS_$_NSPasteboard", "_OBJC_CLASS_$_JSContext")
    for t <- triggers do assertEquals(reqs(imp((base :+ t)*)()()()), Set(Unrestricted), t)
    assertEquals(reqs(imp(base*)("_dlopen" -> "/opt/x/lib/libplugin.dylib")()()), Set(Unrestricted), "transitive dlopen")

  test("libraries: networking libs add NetAccess; interpreter, GUI and audio frameworks ⇒ Unrestricted"):
    assertEquals(reqs(imp(base*)()("/opt/homebrew/lib/libcurl.4.dylib")()), Set(FileRead, NetAccess))
    for l <- List("/opt/homebrew/lib/libpython3.12.dylib", "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
        "/System/Library/Frameworks/ScreenCaptureKit.framework/Versions/A/ScreenCaptureKit",
        "/System/Library/Frameworks/AVFoundation.framework/Versions/A/AVFoundation") do
      assertEquals(reqs(imp(base*)()(l)()), Set(Unrestricted), l)

  test("entitlements: network ones add NetAccess; code-loading, JIT, TCC and keychain ones ⇒ Unrestricted"):
    assertEquals(reqs(imp(base*)()()("com.apple.security.network.client")), Set(FileRead, NetAccess))
    for e <- List("com.apple.security.cs.disable-library-validation", "com.apple.security.cs.allow-jit",
        "com.apple.private.tcc.allow", "keychain-access-groups") do
      assertEquals(reqs(imp(base*)()()(e)), Set(Unrestricted), e)

  test("OS frameworks: only modelled ones are allowed; private and unmodelled public frameworks ⇒ Unrestricted"):
    val fw = "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation"
    assertEquals(reqs(imp(base*)()(fw, "/usr/lib/libSystem.B.dylib")()), Set(FileRead))
    for l <- List("/System/Library/PrivateFrameworks/CoreSymbolication.framework/Versions/A/CoreSymbolication",
        "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics",
        "/System/Library/Frameworks/ImageIO.framework/Versions/A/ImageIO") do
      assertEquals(reqs(imp(base*)()(l)()), Set(Unrestricted), l)

  test("Foundation convenience APIs that write files or load URLs (invisible below the framework) add W / N"):
    assertEquals(reqs(imp((base :+ "_OBJC_CLASS_$_NSData")*)()()()), Set(FileRead, FileWrite, NetAccess))
    assertEquals(reqs(imp((base :+ "_OBJC_CLASS_$_NSFileManager")*)()()()), Set(FileRead, FileWrite))
    assertEquals(reqs(imp((base :+ "_$s10Foundation4DataV8contentsACSgAA3URLV_tKcfC")*)()()()), Set(FileRead, FileWrite, NetAccess))
    assertEquals(reqs(imp((base :+ "_CFURLWriteDataAndPropertiesToResource")*)()()()), Set(FileRead, FileWrite))

  test("modelled frameworks' state-changing APIs ⇒ Unrestricted"):
    for s <- List("_IORegistryEntrySetCFProperty", "_IOServiceOpen", "_DADiskUnmount", "_LSSetDefaultHandlerForURLScheme",
        "_AuthorizationCreate", "_SMJobBless", "_SCDynamicStoreSetValue") do
      assertEquals(reqs(imp((base :+ s)*)()()()), Set(Unrestricted), s)

  test("fewer than 5 imports ⇒ Unrestricted (static binary or loader: can't see)"):
    assertEquals(reqs(imp("_exit")()()()), Set(Unrestricted))

  test("interpreter names ⇒ Unrestricted, by name or resolved basename"):
    assertEquals(reqs(imp(base*)()()(), "python3.13"), Set(Unrestricted))
    assertEquals(Rules.classify("py", "/opt/x/bin/python3.13", imp(base*)()()())._1, Set(Unrestricted))

  test("unresolved dylibs ⇒ Unrestricted"):
    assertEquals(reqs(imp(base*)()()().copy(unresolved = List("@rpath/libx.dylib"))), Set(Unrestricted))

  test("evidence names the trigger and where it came from"):
    val (_, ev) = Rules.classify("tar", "/usr/bin/tar", imp(base*)("_posix_spawnp" -> "/usr/lib/libarchive.2.dylib")()())
    assert(ev.exists(e => e.contains("posix_spawnp") && e.contains("libarchive")), ev)
