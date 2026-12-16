package zubr.gen

import java.nio.file.{Files, Path}
import Req.*

class InferSuite extends munit.FunSuite:
  private val boring = Imports(Set("_printf", "_exit", "_malloc", "_free", "_strlen"), Map.empty, Set.empty, Set.empty, Nil)
  private def fake(r: Either[String, Imports]): Extractor = _ => r
  private def exe(kind: ExeKind, name: String = "tool") = Exe(name, s"/opt/x/$name", s"/opt/x/$name", kind)

  test("format gate: scripts, unreadable, unresolved and non-Mach-O fall back to Unrestricted with the reason"):
    val i = Infer(Right(fake(Right(boring))))
    for (k, why) <- List(ExeKind.Script("perl") -> "perl", ExeKind.Unreadable -> "unreadable",
        ExeKind.Unresolved("xcrun --find x failed") -> "xcrun --find x failed", ExeKind.Other -> "Mach-O") do
      val d = i.define(exe(k))
      assertEquals(d.reqs, Set(Unrestricted), k)
      d.origin match
        case Origin.Fallback(r) => assert(r.contains(why), r)
        case o                  => fail(s"$k: expected Fallback, got $o")

  test("Mach-O: static analysis result with evidence"):
    val d = Infer(Right(fake(Right(boring.copy(direct = boring.direct + "_connect"))))).define(exe(ExeKind.MachO))
    assertEquals(d.reqs, Set(FileRead, NetAccess))
    assert(d.origin.isInstanceOf[Origin.Inferred], d.origin)

  test("missing analysis tools (no Command Line Tools) ⇒ Fallback for every non-curated Mach-O"):
    val d = Infer(Left("Xcode Command Line Tools missing")).define(exe(ExeKind.MachO))
    assertEquals((d.reqs, d.origin), (Set(Unrestricted), Origin.Fallback("Xcode Command Line Tools missing")))

  test("analysis failure on one binary ⇒ Fallback for it"):
    val d = Infer(Right(fake(Left("dyld_info: bad")))).define(exe(ExeKind.MachO))
    assertEquals(d.reqs, Set(Unrestricted))

  test("curated wins over analysis, and carries the builder"):
    val i = Infer(Right(fake(Right(boring))))
    val d = i.define(Exe("find", "/usr/bin/find", "/usr/bin/find", ExeKind.MachO))
    assertEquals((d.reqs, d.builder), (Set(Unrestricted), Some("find")))
    assert(d.origin.isInstanceOf[Origin.Curated])
    assertEquals(Infer(Right(fake(Right(boring))), useCatalog = false)
      .define(Exe("rm", "/bin/rm", "/bin/rm", ExeKind.MachO)).origin.isInstanceOf[Origin.Inferred], true)

  // ---- 97 hand-labelled commands: inference ALONE must not under-approximate ----
  private lazy val labelled: List[(String, String)] =
    ujson.read(scala.io.Source.fromResource("labelled-08.json").mkString)("rows").arr.toList.map(r => r("name").str -> r("truth").str)

  private def under(reqs: Set[Req], truth: String): List[String] =
    if reqs(Unrestricted) then Nil
    else
      List(
        Option.when(truth == "U" || truth.contains('S'))("needs Unrestricted (U or spawns)"),
        Option.when(truth.contains('W') && !reqs(FileWrite))("missing FileWrite"),
        Option.when(truth.contains('N') && !reqs(NetAccess))("missing NetAccess"),
        Option.when(truth.contains('K') && !reqs(ProcessControl))("missing ProcessControl"),
        Option.when(truth.contains('R') && !reqs(FileRead))("missing FileRead")
      ).flatten

  test("the under-approximation check detects each kind of miss (mutation check)"):
    assert(under(Set(FileRead), "U").nonEmpty)
    assert(under(Set(FileRead, FileWrite), "RWS").nonEmpty)
    assert(under(Set(FileRead), "RW").nonEmpty)
    assert(under(Set(FileRead), "RN").nonEmpty)
    assert(under(Set(FileRead), "K").nonEmpty)
    assertEquals(under(Set(Unrestricted), "RWNS"), Nil)

  test("labelled set: zero under-approximations from static inference alone (catalog off; macOS + CLT)"):
    val tools = DyldInfo.extractor()
    assume(System.getProperty("os.name").startsWith("Mac") && tools.isRight, s"needs macOS + CLT: ${tools.left.toOption}")
    val scan    = PathScan.scan(sys.env.getOrElse("PATH", ""))
    val onPath  = scan.found.map(c => c.name -> c.path).toMap
    val r       = Resolver()
    val infer   = Infer(tools, useCatalog = false)
    val present = labelled.filter((n, _) => onPath.contains(n))
    val defs    = present.map((n, t) => (infer.define(r.resolve(n, onPath(n))), t))
    val problems = for (d, t) <- defs; p <- under(d.reqs, t) yield s"${d.exe.name} (truth $t, inferred ${d.reqs.mkString("+")}, ${d.origin}): $p"
    // Record, don't tune: how many came out Unrestricted, and from which layer.
    val unr = defs.count(_._1.reqs(Unrestricted))
    println(s"labelled: ${present.size}/${labelled.size} on PATH; Unrestricted $unr; " +
      s"fallback ${defs.count(_._1.origin.isInstanceOf[Origin.Fallback])}; problems ${problems.size}")
    assert(present.size >= 60, s"only ${present.size} labelled commands on PATH")
    assert(problems.isEmpty, problems.mkString("\n"))

  test("observed classes (08): yq (Go) and scripts are Unrestricted"):
    val tools = DyldInfo.extractor()
    assume(System.getProperty("os.name").startsWith("Mac") && tools.isRight, "needs macOS + CLT")
    val onPath = PathScan.scan(sys.env.getOrElse("PATH", "")).found.map(c => c.name -> c.path).toMap
    val infer  = Infer(tools, useCatalog = false)
    for n <- List("yq", "shasum") if onPath.contains(n) do
      assertEquals(infer.define(Resolver().resolve(n, onPath(n))).reqs, Set(Unrestricted), n)
