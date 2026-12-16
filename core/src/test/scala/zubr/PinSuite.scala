package zubr

import java.nio.file.{Files, Path}

/** `zubr gen --pin`: a command runs only if its binary is still the one that was analysed. */
class PinSuite extends munit.FunSuite:
  private def tmp(): Path = Files.createTempDirectory("zubr-pin").toRealPath()
  private def exe(d: Path, name: String, body: String): Path =
    val f = d.resolve(name)
    Files.writeString(f, s"#!/bin/sh\n$body\n")
    f.toFile.setExecutable(true)
    f
  private def refused(path: Path, pin: String): String =
    intercept[SecurityException](Pin.checked(path.toString, pin)).getMessage

  test("an unchanged binary passes: the path comes back as given"):
    val f = exe(tmp(), "t", "echo hi")
    assertEquals(Pin.checked(f.toString, Pin.sha256(f.toString)), f.toString)
    assertEquals(Pin.checked(f.toString, Pin.sha256(f.toString)), f.toString) // second time from the stamp cache

  test("a changed binary is refused; the message names the path, both hashes and the fix"):
    val f = exe(tmp(), "t", "echo hi")
    val h = Pin.sha256(f.toString)
    Pin.checked(f.toString, h)
    Files.writeString(f, "#!/bin/sh\necho something else\n")
    val now = Pin.sha256(f.toString)
    val m = refused(f, h)
    for part <- List(f.toString, "changed since `zubr gen`", h.take(12), now.take(12), "regenerate") do
      assert(m.contains(part), s"'$part' missing in: $m")

  test("same size and the old mtime restored: still refused (the stamp includes ctime)"):
    val f = exe(tmp(), "t", "echo AA")
    val h = Pin.sha256(f.toString)
    Pin.checked(f.toString, h)
    val mtime = Files.getLastModifiedTime(f)
    Files.writeString(f, "#!/bin/sh\necho BB\n")
    Files.setLastModifiedTime(f, mtime)
    refused(f, h)

  test("a symlink repointed to another binary is refused"):
    val d = tmp()
    val a = exe(d, "a", "echo a")
    exe(d, "b", "echo b")
    val link = Files.createSymbolicLink(d.resolve("l"), a)
    val h = Pin.sha256(link.toString)
    Pin.checked(link.toString, h)
    Files.delete(link)
    Files.createSymbolicLink(link, d.resolve("b"))
    refused(link, h)

  test("a missing binary is refused"):
    assert(refused(tmp().resolve("gone"), "0" * 64).contains("gone"))
