package zubr.gen

import java.nio.file.Files
import Req.*
import Fs.*

class OverridesSuite extends munit.FunSuite:
  private def defn(name: String, path: String, reqs: Set[Req], origin: Origin) =
    Definition(Exe(name, path, path, ExeKind.MachO), reqs, origin)
  private val rm    = defn("rm", "/bin/rm", Set(FileWrite), Origin.Curated("t"))
  private val curl  = defn("curl", "/usr/bin/curl", Set(FileRead, FileWrite, NetAccess), Origin.Curated("t"))
  private val jq    = defn("jq", "/opt/homebrew/bin/jq", Set(Unrestricted), Origin.Inferred(List("Unrestricted: dlopen")))
  private val ff    = defn("ffmpeg", "/opt/homebrew/bin/ffmpeg", Set(Unrestricted), Origin.Inferred(Nil))
  private val ff2   = defn("ffmpeg", "/usr/local/bin/ffmpeg", Set(Unrestricted), Origin.Inferred(Nil))
  private def load(json: String) =
    val f = file(dir(), "overrides.json", json, "rw-r--r--")
    Overrides.load(f).map(_ -> f.toString)

  test("non-curated entries may be lowered; result records the previous set and the file"):
    val Right((o, f)) = load("""{ "overrides": { "jq": ["FileRead"] } }"""): @unchecked
    val Right((List(d), warnings)) = o.applyTo(List(jq)): @unchecked
    assertEquals((d.reqs, d.origin, warnings), (Set(FileRead), Origin.Override(Set(Unrestricted), f), Nil))

  test("curated entries may be raised but not lowered (also not sideways)"):
    val Right((o, _)) = load("""{ "overrides": { "curl": ["Unrestricted"], "rm": ["FileRead"] } }"""): @unchecked
    o.applyTo(List(curl, rm)) match
      case Left(errs) => assert(errs.exists(e => e.contains("rm") && e.contains("curated")), errs)
      case Right(r)   => fail(s"lowering curated rm was accepted: $r")
    val Right((r2, _)) = load("""{ "overrides": { "curl": ["Unrestricted"] } }"""): @unchecked
    assertEquals(r2.applyTo(List(curl)).map(_._1.map(_.reqs)), Right(List(Set(Unrestricted))))

  test("an absolute path key wins over a name key"):
    val Right((o, _)) = load("""{ "overrides": { "ffmpeg": ["NetAccess"], "/opt/homebrew/bin/ffmpeg": ["FileRead", "FileWrite"] } }"""): @unchecked
    val Right((ds, _)) = o.applyTo(List(ff, ff2)): @unchecked
    assertEquals(ds.map(_.reqs), List(Set(FileRead, FileWrite), Set(NetAccess)))

  test("unknown permission names are a startup error naming them"):
    load("""{ "overrides": { "jq": ["FileRaed"] } }""") match
      case Left(e)  => assert(e.contains("FileRaed") && e.contains("jq"), e)
      case Right(_) => fail("accepted an unknown permission")

  test("malformed files are errors; keys matching nothing are warnings"):
    assert(load("""{ "overrides": [] }""").isLeft)
    assert(load("""not json""").isLeft)
    assert(load("""{ "overrides": { "jq": "FileRead" } }""").isLeft)
    assert(load("""{ "overrides": { "": ["FileRead"] } }""").isLeft)
    val Right((o, _)) = load("""{ "overrides": { "nosuchtool": ["FileRead"] } }"""): @unchecked
    assertEquals(o.applyTo(List(jq)).map(_._2), Right(List("override 'nosuchtool' matches no command on PATH")))

  test("results are normalised (Unrestricted absorbs the rest)"):
    val Right((o, _)) = load("""{ "overrides": { "jq": ["FileRead", "Unrestricted"] } }"""): @unchecked
    assertEquals(o.applyTo(List(jq)).map(_._1.head.reqs), Right(Set(Unrestricted)))

  test("missing file ⇒ no overrides"):
    assertEquals(Overrides.loadIfExists(dir().resolve("none.json")).map(_.entries), Right(Map.empty))
