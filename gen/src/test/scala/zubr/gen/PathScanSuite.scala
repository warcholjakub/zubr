package zubr.gen

import Fs.*

class PathScanSuite extends munit.FunSuite:
  test("first match wins; later ones are recorded as shadowed"):
    val (a, b) = (dir(), dir())
    val (ax, bx, by) = (file(a, "x"), file(b, "x"), file(b, "y"))
    val s = PathScan.scan(s"$a:$b")
    assertEquals(s.found, List(Candidate("x", ax.toString), Candidate("y", by.toString)))
    assertEquals(s.shadowed, List(Shadowed("x", bx.toString, ax.toString)))

  test("non-executable files, directories and broken symlinks are ignored; symlinks to executables are kept"):
    val a = dir()
    file(a, "noexec", mode = "rw-r--r--")
    java.nio.file.Files.createDirectory(a.resolve("subdir"))
    link(a, "broken", a.resolve("missing"))
    val l = link(a, "ls", "/bin/ls")
    assertEquals(PathScan.scan(a.toString).found, List(Candidate("ls", l.toString)))

  test("empty, relative and missing PATH entries are rejected with a reason (Go ErrDot rule)"):
    val a = dir()
    file(a, "x")
    val s = PathScan.scan(s":$a:.:bin:/nonexistent/zubr")
    assertEquals(s.found.map(_.name), List("x"))
    assertEquals(s.rejectedDirs.map(_._1), List("", ".", "bin", "/nonexistent/zubr"))
    assert(s.rejectedDirs(0)._2.contains("empty"), s.rejectedDirs)
    assert(s.rejectedDirs(1)._2.contains("relative"), s.rejectedDirs)
    assert(s.rejectedDirs(3)._2.contains("not a directory"), s.rejectedDirs)

  test("a directory listed twice (directly or via a symlink) is scanned once and shadows nothing"):
    val a = dir()
    file(a, "x")
    val alias = link(dir(), "alias", a)
    val s = PathScan.scan(s"$a:$alias:$a")
    assertEquals(s.found.map(_.name), List("x"))
    assertEquals(s.shadowed, Nil)
    assertEquals(s.rejectedDirs.map(_._2.takeWhile(_ != ' ')), List("duplicate", "duplicate"))

  test("names with '$', control characters or a leading '-' are skipped and reported"):
    val a = dir()
    for n <- List("a$b", "a\nb", "a\u0001b", "-rf") do file(a, n)
    file(a, "ok")
    val s = PathScan.scan(a.toString)
    assertEquals(s.found.map(_.name), List("ok"))
    assertEquals(s.skippedNames.map(_._1).sorted, List("-rf", "a\u0001b", "a\nb", "a$b").sorted)

  test("directories with spaces work"):
    val a = java.nio.file.Files.createDirectory(dir().resolve("with space"))
    file(a, "x")
    assertEquals(PathScan.scan(a.toString).found.map(_.name), List("x"))

  test("entries resolves each candidate"):
    val a = dir()
    wrapper(a, "w", "/bin/ls")
    val List(e) = PathScan.entries(a.toString)
    assertEquals((e.name, e.resolved, e.via), ("w", real("/bin/ls"), List(Hop.ShellWrapper("/bin/ls"))))
