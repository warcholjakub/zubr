package zubr.gen

import java.nio.file.{Files, Path}
import java.util.jar.JarFile
import scala.jdk.CollectionConverters.*

/** The TACIT plugin jar. (That tacit's PluginLoader accepts it is checked in capybaraclaw: zubr must not
 *  depend on TACIT.)
 */
class PluginJarSuite extends munit.FunSuite:
  private def coreLocation = Path.of(classOf[zubr.Has[?]].getProtectionDomain.getCodeSource.getLocation.toURI)

  private def generatedClasses(): Path =
    val d = Files.createTempDirectory("gen-classes")
    Files.createDirectories(d.resolve("zubr"))
    Files.write(d.resolve("zubr/cmd$.class"), Array[Byte](1, 2, 3))
    Files.write(d.resolve("zubr/cmd$rm$.class"), Array[Byte](4))
    d

  private def write(core: Path = coreLocation): (Path, JarFile) =
    val out = Files.createTempDirectory("plugin").resolve("zubr-plugin.jar")
    PluginJar.write(out, generatedClasses(), core, "# zubr commands\n", "0.1.0-test")
    (out, JarFile(out.toFile))

  private def text(j: JarFile, name: String) = String(j.getInputStream(j.getEntry(name)).readAllBytes(), "UTF-8")

  test("contains the manifest, preamble, api docs, core classes and generated classes"):
    val (_, j) = write()
    val names = j.entries.asScala.map(_.getName).toSet
    for n <- List("tacit-plugin.json", "preamble.scala", "api-docs.md", "zubr/Has.class", "zubr/Has.tasty",
      "zubr/Caps$.class", "zubr/cmd$.class", "zubr/cmd$rm$.class") do assert(names(n), s"missing $n")
    assert(!names.exists(_.startsWith("tacit/")), "must not bundle tacit-library")
    assertEquals(text(j, "api-docs.md"), "# zubr commands\n")

  test("manifest: what tacit's PluginLoader requires, extend-core, entry points"):
    assertEquals(PluginJar.version, "0.1.0-SNAPSHOT") // from the build
    val (_, j) = write()
    val m = ujson.read(text(j, "tacit-plugin.json"))
    assertEquals(m("schemaVersion").num, 1.0)
    assertEquals(m("id").str, "zubr")
    assertEquals(m("version").str, "0.1.0-test")
    assertEquals(m("apiMode").str, "extend-core")
    assert(m("name").str.nonEmpty && m("description").str.contains("permissions"))
    assertEquals(m("entrypoint")("preamble").str, "preamble.scala")
    assertEquals(m("entrypoint")("apiDocs").str, "api-docs.md")

  test("preamble routes every permission request to the host oracle under the plugin id, and returns Allow"):
    val (_, j) = write()
    val p = text(j, "preamble.scala")
    assert(p.linesIterator.next() == "import zubr.*", p) // agent code sees cmd, Agent, FileWrite, ... (REPL keeps imports)
    assert(p.contains("zubr.Approvals.install"), p)
    assert(p.contains("""tacit.library.PluginPermissions.require("zubr", n, Set.empty, reason)"""), p)
    assert(p.contains("zubr.Decision.Allow"), p)

  test("core given as a jar works too (only zubr/ is taken from it); output is reproducible"):
    val (jar1, _) = write()
    val coreJar = Files.createTempDirectory("corejar").resolve("core.jar")
    val jos = java.util.jar.JarOutputStream(Files.newOutputStream(coreJar))
    try
      jos.putNextEntry(java.util.jar.JarEntry("META-INF/other.txt")); jos.closeEntry()
      Files.walk(coreLocation).iterator.asScala.filter(Files.isRegularFile(_)).foreach { f =>
        jos.putNextEntry(java.util.jar.JarEntry(coreLocation.relativize(f).toString))
        jos.write(Files.readAllBytes(f))
        jos.closeEntry()
      }
    finally jos.close()
    val (_, j) = write(coreJar)
    assert(j.getEntry("zubr/Has.class") != null && j.getEntry("zubr/Has.tasty") != null)
    assert(j.getEntry("META-INF/other.txt") == null)
    val (jar2, _) = write()
    assertEquals(Files.readAllBytes(jar1).toSeq, Files.readAllBytes(jar2).toSeq)

  test("a class in both core and the generated classes is an error, not a silent overwrite"):
    val gen = generatedClasses()
    Files.write(gen.resolve("zubr/Has.class"), Array[Byte](9))
    val e = intercept[IllegalArgumentException](
      PluginJar.write(Files.createTempDirectory("p").resolve("x.jar"), gen, coreLocation, "", "v"))
    assert(e.getMessage.contains("zubr/Has.class"), e.getMessage)

  test("the preamble compiles (agent compiler) and routes allow/deny through PluginPermissions.require"):
    // stand-in for tacit-library's oracle: denies NetAccess, records every call
    val stub =
      """package tacit.library
        |object PluginPermissions:
        |  val calls = scala.collection.mutable.ListBuffer.empty[String]
        |  def require(plugin: String, permission: String, items: Set[String] = Set.empty, reason: String = ""): Unit =
        |    calls += s"$plugin/$permission/${items.size}/$reason"
        |    if permission == "NetAccess" then throw SecurityException(s"denied $plugin/$permission")
        |""".stripMargin
    val main =
      s"""object Main:
         |  def main(args: Array[String]): Unit =
         |${PluginJar.preamble.linesIterator.map("    " + _).mkString("\n")}
         |    val ok = Agent.requestPermissions[FileRead & FileWrite]("tidy") { 1 }
         |    val denied = try { Agent.requestPermissions[NetAccess]("fetch") { 2 }; "ran" } catch case e: SecurityException => e.getMessage
         |    println(ok.toString + " " + denied + " " + tacit.library.PluginPermissions.calls.mkString(","))
         |""".stripMargin
    zubr.testkit.CompileHarness.run(main, zubr.testkit.CompileHarness.cc, List(stub)) match
      case Left(errs) => fail(s"did not compile: $errs")
      case Right(out) =>
        assertEquals(out.trim, "1 denied zubr/NetAccess zubr/FileRead/0/tidy,zubr/FileWrite/0/tidy,zubr/NetAccess/0/fetch")
