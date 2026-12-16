package zubr.cli

import java.nio.file.{Files, Path}
import scala.concurrent.duration.*
import scala.jdk.CollectionConverters.*

/** The native binary (`sbt cliNative/nativeLink`) against the JVM CLI: same files, same pins, a working cache, and
 *  core handed to scala-cli by coordinates. Skipped, visibly, when the binary is missing or older than the sources
 *  (so a stale binary never passes); `sbt testNative` links first and then runs this suite.
 */
class NativeSuite extends munit.FunSuite:
  override val munitTimeout = 20.minutes

  private val repo = Path.of(sys.props("zubr.repo"))
  private val bin  = Path.of(sys.props("zubr.native.bin"))
  private def tmp() = Files.createTempDirectory("native")

  override def beforeEach(context: BeforeEach): Unit =
    assume(Files.isExecutable(bin), s"no native binary at $bin: run `sbt testNative`")
    val sources = List("core", "gen", "cli").map(m => repo.resolve(s"$m/src/main"))
    val newest = sources.flatMap { d =>
      val s = Files.walk(d); try s.iterator.asScala.filter(Files.isRegularFile(_)).map(Files.getLastModifiedTime(_)).toList finally s.close()
    }.max
    assume(Files.getLastModifiedTime(bin).compareTo(newest) >= 0, s"$bin is older than the sources: run `sbt testNative`")

  final case class Run(code: Int, out: String, err: String)

  private def native(cwd: Path, path: String, cache: Path, args: String*): Run =
    val pb = ProcessBuilder((bin.toString +: args)*).directory(cwd.toFile)
    val env = pb.environment()
    env.clear()
    env.put("PATH", path); env.put("HOME", sys.props("user.home")); env.put("ZUBR_CACHE", cache.toString)
    val out = Files.createTempFile("native", ".out"); val err = Files.createTempFile("native", ".err")
    pb.redirectOutput(out.toFile).redirectError(err.toFile).redirectInput(ProcessBuilder.Redirect.from(java.io.File("/dev/null")))
    val code = pb.start().waitFor()
    Run(code, Files.readString(out), Files.readString(err))

  /** The JVM CLI in-process, same PATH, its own cache. */
  private def jvm(cwd: Path, path: String, args: String*): Run =
    val out = StringBuilder(); val err = StringBuilder()
    val c = Ctx(env = Map("PATH" -> path), cwd = cwd, euid = () => 501, out = s => out.append(s).append('\n'),
      err = s => err.append(s).append('\n'), spawn = Ctx.captureSpawn, cache = Some(cwd.resolve("jvm-cache.json")))
    Run(Main.exec(args.toList, c), out.toString, err.toString)

  private def sameOutput(path: String, args: String*): Unit =
    val n = tmp(); val j = tmp()
    val rn = native(n, path, n.resolve("native-cache.json"), args*)
    val rj = jvm(j, path, args*)
    assertEquals((rn.code, rj.code), (0, 0), s"native: ${rn.err}\njvm: ${rj.err}")
    for f <- List("Commands.scala", "api-docs.md") do
      assertEquals(Files.readString(n.resolve(".zubr").resolve(f)), Files.readString(j.resolve(".zubr").resolve(f)), f)
    assertEquals(rn.out.replace(n.toString, "D"), rj.out.replace(j.toString, "D"))

  test("gen --only --pin: the same files as the JVM CLI (so the native sha256 agrees)"):
    sameOutput("/bin:/usr/bin", "gen", "--pin", "--only", "rm,ls,find,cat")

  test("gen on the real PATH: the same files as the JVM CLI"):
    sameOutput(sys.env.getOrElse("PATH", "/usr/bin:/bin"), "gen")

  test("the definition cache works natively (inferred definitions are stored with their stamps)"):
    val d = tmp(); val cache = d.resolve("c.json")
    // Curated commands (rm, ls, …) never reach the cache: these two are inferred.
    assertEquals(native(d, "/usr/bin", cache, "gen", "--only", "xar,write").code, 0)
    val saved = if Files.exists(cache) then Files.readString(cache) else ""
    assert(saved.contains("/usr/bin/xar") && saved.contains("/usr/bin/write"), s"cache: ${saved.take(300)}")

  test("run hands core to scala-cli: the locally published jar if there is one, else by coordinates"):
    val org = Main.props.getProperty("organization"); val ver = Main.props.getProperty("version")
    val d = tmp()
    val fake = Files.createDirectories(d.resolve("fakebin")).resolve("scala-cli")
    Files.writeString(fake, s"#!/bin/sh\nprintf '%s\\n' \"$$@\" > '${d.resolve("args.txt")}'\n")
    fake.toFile.setExecutable(true)
    Files.writeString(d.resolve("s.scala"), "@main def s() = ()")
    // --out: keep the user's ~/Library/Caches/zubr/run untouched by tests
    val r = native(d, s"${fake.getParent}:/bin:/usr/bin", d.resolve("c.json"), "run", "--out", "out", "--only", "rm", "s.scala")
    assertEquals(r.code, 0, r.err)
    val args = Files.readAllLines(d.resolve("args.txt")).asScala.toList
    // user.home comes from the user database, not $HOME, on both platforms (as for sbt and coursier), so only the
    // branch that holds on this machine is checked: after `sbt core/publishLocal`, the local jar.
    val jar = Path.of(sys.props("user.home"), ".ivy2/local", org, "zubr-core_3", ver, "jars", "zubr-core_3.jar")
    if Files.isRegularFile(jar) then
      assert(args.containsSlice(List("--jar", jar.toString)) && !args.contains("--dep"), args.toString)
    else assert(args.containsSlice(List("--dep", s"$org::zubr-core:$ver")) && !args.contains("--jar"), args.toString)
