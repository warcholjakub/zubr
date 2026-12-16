package zubr.gen

import java.nio.file.{Files, Path}
import java.nio.file.attribute.FileTime
import Req.*
import Fs.*

class DefCacheSuite extends munit.FunSuite:
  private final class Counting(reqsFor: String => Imports) extends Extractor:
    @volatile var calls = 0
    def imports(resolved: String) = { calls += 1; Right(reqsFor(resolved)) }

  private val boring = Imports(Set("_printf", "_exit", "_malloc", "_free", "_strlen"), Map.empty, Set.empty, Set.empty, Nil)
  private def macho(p: Path, name: String = "t") = Exe(name, p.toString, p.toString, ExeKind.MachO)
  private def cache(dir: Path, os: String = "25A1", dev: String = "/dev1") = DefCache.open(dir.resolve("defs.json"), os, dev)
  private def bump(p: Path) = Files.setLastModifiedTime(p, FileTime.fromMillis(Files.getLastModifiedTime(p).toMillis + 5000))

  test("stamps use the portable file key (Scala Native has no \"unix:\" view): same inode as unix:ino"):
    val f = Files.writeString(Files.createTempDirectory("stamp").resolve("x"), "x")
    val st = DefCache.stamp(f.toString).getOrElse(fail("no stamp"))
    assertEquals(st.inode, Files.getAttribute(f, "unix:ino").asInstanceOf[Long])
    assertEquals(st.size, 1L)
    assertEquals(DefCache.stamp(f.resolveSibling("missing").toString), None)

  test("TempFile.fresh: distinct, existing, empty files even with many threads at once"):
    val pool = java.util.concurrent.Executors.newFixedThreadPool(8)
    val made = java.util.concurrent.ConcurrentLinkedQueue[Path]()
    try
      val fs = (1 to 8).map(_ => pool.submit(new Runnable { def run(): Unit =
        for _ <- 1 to 500 do made.add(TempFile.fresh("zubr-test", ".out")) }))
      fs.foreach(_.get())
    finally pool.shutdown()
    import scala.jdk.CollectionConverters.*
    val all = made.asScala.toList
    try
      assertEquals(all.distinct.size, 4000)
      assert(all.forall(p => Files.isRegularFile(p) && Files.size(p) == 0))
    finally all.foreach(Files.deleteIfExists)

  test("two processes whose random generators agree (Scala Native seeds by time) still get disjoint files"):
    val base = dir()
    val a = TempDir(base, scala.util.Random(42), () => 0L); val b = TempDir(base, scala.util.Random(42), () => 0L)
    val fa = (1 to 50).map(_ => a.fresh("x", ".out")); val fb = (1 to 50).map(_ => b.fresh("x", ".out"))
    assertNotEquals(a.id, b.id)
    assert(fa.intersect(fb).isEmpty && (fa ++ fb).forall(Files.isRegularFile(_)))
    assert(fa.forall(_.getParent != base), "files live in the process's own directory, made with mkdir (exclusive)")

  test("a temp dir that does not exist (stale TMPDIR) is a clear error"):
    val e = intercept[java.io.IOException](TempDir(dir().resolve("gone"), scala.util.Random(1)).fresh("x", ".out"))
    assert(e.getMessage.contains("TMPDIR"), e.getMessage)

  test("a second run with unchanged files makes zero extractor calls, also across processes (save/load)"):
    val d  = dir()
    val bs = (1 to 3).map(i => file(d, s"b$i", s"bin$i"))
    val x  = Counting(_ => boring)
    val c1 = cache(d)
    bs.foreach(b => Infer(Right(x), cache = Some(c1)).define(macho(b)))
    assertEquals(x.calls, 3)
    bs.foreach(b => Infer(Right(x), cache = Some(c1)).define(macho(b)))
    assertEquals(x.calls, 3)
    c1.save()
    val defs = bs.map(b => Infer(Right(x), cache = Some(cache(d))).define(macho(b)))
    assertEquals(x.calls, 3)
    assertEquals(defs.map(_.reqs).toSet, Set(Set(FileRead)))
    assert(defs.forall(_.origin.isInstanceOf[Origin.Inferred]))

  test("touching one binary invalidates only it"):
    val d       = dir()
    val (a, b)  = (file(d, "a", "A"), file(d, "b", "B"))
    val x       = Counting(_ => boring)
    val c       = cache(d)
    val inf     = Infer(Right(x), cache = Some(c))
    inf.define(macho(a)); inf.define(macho(b))
    bump(a)
    inf.define(macho(a)); inf.define(macho(b))
    assertEquals(x.calls, 3)

  test("a same-size in-place rewrite with the mtime restored still invalidates (ctime), as does a size change"):
    val d   = dir()
    val a   = file(d, "a", "AAAA")
    val x   = Counting(_ => boring)
    val inf = Infer(Right(x), cache = Some(cache(d)))
    inf.define(macho(a))
    val mtime = Files.getLastModifiedTime(a)
    Thread.sleep(20)
    Files.writeString(a, "BBBB") // same size, same inode
    Files.setLastModifiedTime(a, mtime)
    inf.define(macho(a))
    assertEquals(x.calls, 2, "ctime changed: re-analysed")
    Files.writeString(a, "CCCCC"); Files.setLastModifiedTime(a, mtime)
    inf.define(macho(a))
    assertEquals(x.calls, 3, "size changed: re-analysed")

  test("stamps carry ctime and device, read the same way the JVM's unix view reports them"):
    val f  = Files.writeString(Files.createTempDirectory("stamp").resolve("x"), "x")
    val st = DefCache.stamp(f.toString).getOrElse(fail("no stamp"))
    assertEquals(st.ctimeNs, Files.getAttribute(f, "unix:ctime").asInstanceOf[FileTime].to(java.util.concurrent.TimeUnit.NANOSECONDS))
    assertEquals(st.dev, Files.getAttribute(f, "unix:dev").asInstanceOf[Long])

  test("a changed non-OS dylib in the closure invalidates the binaries that use it"):
    val d   = dir()
    val lib = file(d, "libx.dylib", "L")
    val bin = file(d, "bin", "B")
    val x   = Counting(_ => boring.copy(dylibs = Set(lib.toString, "/usr/lib/libSystem.B.dylib")))
    val inf = Infer(Right(x), cache = Some(cache(d)))
    inf.define(macho(bin)); inf.define(macho(bin))
    assertEquals(x.calls, 1)
    Files.writeString(lib, "changed")
    inf.define(macho(bin))
    assertEquals(x.calls, 2)

  test("the same binary under two names is classified per name (interpreter-name rule)"):
    val d   = dir()
    val b   = file(d, "b", "B")
    val inf = Infer(Right(Counting(_ => boring)), cache = Some(cache(d)))
    assertEquals(inf.define(macho(b, "tool")).reqs, Set(FileRead))
    assertEquals(inf.define(macho(b, "python3")).reqs, Set(Unrestricted))

  test("a different OS build, developer dir or rules version discards the cache"):
    val d = dir()
    val b = file(d, "b", "B")
    val x = Counting(_ => boring)
    val c = cache(d); Infer(Right(x), cache = Some(c)).define(macho(b)); c.save()
    Infer(Right(x), cache = Some(cache(d, os = "25A2"))).define(macho(b))
    Infer(Right(x), cache = Some(cache(d, dev = "/dev2"))).define(macho(b))
    assertEquals(x.calls, 3)
    val json = ujson.read(Files.readString(d.resolve("defs.json")))
    json("rulesVersion") = Rules.version + 1
    Files.writeString(d.resolve("defs.json"), json.render())
    Infer(Right(x), cache = Some(cache(d))).define(macho(b))
    assertEquals(x.calls, 4)

  test("failed analyses are not cached (may be transient)"):
    val d = dir()
    val b = file(d, "b", "B")
    var calls = 0
    val failing: Extractor = _ => { calls += 1; Left("timed out") }
    val inf = Infer(Right(failing), cache = Some(cache(d)))
    inf.define(macho(b)); inf.define(macho(b))
    assertEquals(calls, 2)

  test("a corrupt cache file is ignored, not fatal"):
    val d = dir()
    Files.writeString(d.resolve("defs.json"), "{not json")
    val b = file(d, "b", "B")
    assertEquals(Infer(Right(Counting(_ => boring)), cache = Some(cache(d))).define(macho(b)).reqs, Set(FileRead))

  test("xcrun answers are memoised per developer dir and persisted"):
    val d = dir()
    var asked = List.empty[String]
    val under: String => Either[String, String] = n => { asked ::= n; Right(s"/dev/$n") }
    val c = cache(d)
    assertEquals(c.xcrunFind(under)("git"), Right("/dev/git"))
    assertEquals(c.xcrunFind(under)("git"), Right("/dev/git"))
    c.save()
    assertEquals(cache(d).xcrunFind(under)("git"), Right("/dev/git"))
    assertEquals(asked, List("git"))
    cache(d, dev = "/dev2").xcrunFind(under)("git")
    assertEquals(asked, List("git", "git"))

  test("a transient xcrun failure (timeout, I/O error) is not persisted; 'tool not found' is"):
    val d = dir()
    var asked = List.empty[String]
    val under: String => Either[String, String] = n =>
      asked ::= n
      n match
        case "slow" => Left("timed out")
        case "io"   => Left("java.io.IOException: boom")
        case _      => Left("xcrun: error: unable to find utility \"" + n + "\", not a developer tool or in PATH")
    val c = cache(d)
    for t <- List("slow", "io", "gone") do c.xcrunFind(under)(t)
    c.save()
    asked = Nil
    val again = cache(d)
    for t <- List("slow", "io", "gone") do again.xcrunFind(under)(t)
    assertEquals(asked.sorted, List("io", "slow"))
