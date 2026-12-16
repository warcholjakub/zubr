package zubr.gen

import java.nio.file.{Files, Path}
import Fs.*

class ResolveSuite extends munit.FunSuite:
  private def fakeXcrun(answer: String => Either[String, String]) =
    val asked = scala.collection.mutable.ListBuffer.empty[String]
    (Resolver(xcrunFind = n => { asked += n; answer(n) }), asked)

  private val shimPresent = isMac && Files.exists(Path.of("/usr/bin/git"))

  test("a plain binary resolves to itself, no hops"):
    assume(isMac, "macOS only")
    assertEquals(Resolver().resolve("ls", "/bin/ls"), Exe("ls", "/bin/ls", "/bin/ls", ExeKind.MachO))

  test("symlink: resolved is the realpath, hop recorded"):
    val l = link(dir(), "myls", "/bin/ls")
    val e = Resolver().resolve("myls", l.toString)
    assertEquals((e.invoked, e.resolved, e.via), (l.toString, real("/bin/ls"), List(Hop.Symlink(real("/bin/ls")))))

  test("thin wrapper resolves to its target; wrapper -> symlink -> binary"):
    val d = dir()
    val w = wrapper(d, "w", "/bin/ls")
    assertEquals(Resolver().resolve("w", w.toString).via, List(Hop.ShellWrapper("/bin/ls")))
    val l  = link(d, "l", "/bin/ls")
    val w2 = wrapper(d, "w2", l.toString)
    val e  = Resolver().resolve("w2", w2.toString)
    assertEquals((e.resolved, e.kind, e.via), (real("/bin/ls"), FileKind.detect(Path.of("/bin/ls")),
      List(Hop.ShellWrapper(l.toString), Hop.Symlink(real("/bin/ls")))))

  test("a non-wrapper script stays a script"):
    val s = file(dir(), "s", "#!/bin/sh\necho hi\n")
    assertEquals(Resolver().resolve("s", s.toString).kind, ExeKind.Script("sh"))

  test("wrapper loops are Unresolved, not a stack overflow"):
    val d = dir()
    wrapper(d, "a", d.resolve("b").toString)
    wrapper(d, "b", d.resolve("a").toString)
    assert(Resolver().resolve("a", d.resolve("a").toString).kind.isInstanceOf[ExeKind.Unresolved])

  test("malformed Mach-O is Unresolved (fail closed)"):
    val p = file(dir(), "bad", MachOImage.thin(List("load" -> "/usr/lib/libA.dylib")).take(40))
    assert(Resolver().resolve("bad", p.toString).kind.isInstanceOf[ExeKind.Unresolved])

  // ---- xcrun shims: the shim picks the tool by basename(argv[0]) (verified on macOS 26.6) ----
  test("xcrun shim: asks xcrun for the invoked name and follows the answer"):
    assume(shimPresent, "macOS with /usr/bin/git shim")
    val (r, asked) = fakeXcrun(_ => Right("/bin/ls"))
    val e = r.resolve("git", "/usr/bin/git")
    assertEquals((e.resolved, e.via, asked.toList), (real("/bin/ls"), List(Hop.XcrunShim("/bin/ls")), List("git")))

  test("xcrun shim reached via a symlink or wrapper asks for the name the shim will see"):
    assume(shimPresent, "macOS with /usr/bin/git shim")
    val d = dir()
    val (r1, asked1) = fakeXcrun(_ => Left("unable to find utility"))
    r1.resolve("mygit", link(d, "mygit", "/usr/bin/git").toString)
    assertEquals(asked1.toList, List("mygit")) // a renamed symlink makes the shim look up "mygit"
    val (r2, asked2) = fakeXcrun(_ => Right("/bin/ls"))
    r2.resolve("g", wrapper(d, "g", "/usr/bin/git").toString)
    assertEquals(asked2.toList, List("git"))

  test("a binary that links libxcselect but is the tool itself (xcrun points back) is Unresolved, explained"):
    assume(shimPresent, "macOS with /usr/bin/git shim")
    val (r, _) = fakeXcrun(_ => Right("/usr/bin/git"))
    r.resolve("git", "/usr/bin/git").kind match
      case ExeKind.Unresolved(why) => assert(why.contains("links libxcselect") && why.contains("points back"), why)
      case k                       => fail(s"expected Unresolved, got $k")

  test("unresolvable xcrun shim is Unresolved with the reason"):
    assume(shimPresent, "macOS with /usr/bin/git shim")
    val (r, _) = fakeXcrun(_ => Left("unable to find utility"))
    r.resolve("git", "/usr/bin/git").kind match
      case ExeKind.Unresolved(why) => assert(why.contains("xcrun --find git") && why.contains("unable to find utility"), why)
      case k                       => fail(s"expected Unresolved, got $k")

  test("names that would be xcrun options are never passed to it"):
    assume(shimPresent, "macOS with /usr/bin/git shim")
    val (r, asked) = fakeXcrun(_ => Right("/bin/ls"))
    assert(r.resolve("-x", link(dir(), "-x", "/usr/bin/git").toString).kind.isInstanceOf[ExeKind.Unresolved])
    assertEquals(asked.toList, Nil)

  test("real xcrun (scrubbed env): /usr/bin/git resolves into the developer dir"):
    assume(shimPresent && Files.isDirectory(Path.of("/Library/Developer/CommandLineTools")), "needs CLT")
    val e = Resolver().resolve("git", "/usr/bin/git")
    assert(e.resolved.startsWith("/Library/Developer/") || e.resolved.startsWith("/Applications/Xcode"), e)
    assert(e.via.head.isInstanceOf[Hop.XcrunShim], e)
    assertEquals(e.kind, ExeKind.MachO)

  // ---- /bin/sh trampoline ----
  test("trampoline: follows the selector"):
    val d   = dir()
    val sel = link(d, "select-sh", "/bin/cat")
    val e   = Resolver(trampolines = Map(real("/bin/ls") -> sel.toString)).resolve("ls", "/bin/ls")
    assertEquals((e.resolved, e.via), (real("/bin/cat"), List(Hop.ShTrampoline(real("/bin/cat")))))

  test("trampoline with a missing selector is Unresolved"):
    val e = Resolver(trampolines = Map(real("/bin/ls") -> "/nonexistent/zubr")).resolve("ls", "/bin/ls")
    assert(e.kind.isInstanceOf[ExeKind.Unresolved], e)

  test("real /bin/sh resolves to the selected shell (macOS)"):
    assume(isMac && Files.exists(Path.of("/private/var/select/sh")), "macOS only")
    val e = Resolver().resolve("sh", "/bin/sh")
    assertEquals(e.resolved, real("/private/var/select/sh"))
    assertEquals(e.via, List(Hop.ShTrampoline(real("/private/var/select/sh"))))
