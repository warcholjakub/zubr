package zubr.gen

import java.nio.file.{Files, Path}
import java.util.jar.{JarEntry, JarFile, JarOutputStream}
import scala.jdk.CollectionConverters.*

/** Packages the generated commands as a TACIT plugin (`extend-core`): core's `zubr/` package (classes and TASTy),
 *  the generated classes, `tacit-plugin.json`, `preamble.scala` and `api-docs.md`. tacit-library is not bundled:
 *  the REPL loads the host's copy, which holds the permission oracle.
 */
object PluginJar:
  val id = "zubr"

  /** zubr's version (from the build). */
  lazy val version: String =
    val p = java.util.Properties()
    val in = getClass.getResourceAsStream("/zubr-gen.properties")
    try p.load(in) finally in.close()
    p.getProperty("version")

  /** Runs in the REPL before agent code: every `Agent.requestPermissions[P]` asks the host oracle, once per
   *  permission name, as `plugin:zubr/<Permission>`. `require` throws `SecurityException` to deny, which
   *  `Approvals` passes on to the agent unchanged.
   */
  val preamble: String =
    s"""|import zubr.*
        |zubr.Approvals.install { (names, reason) =>
        |  names.foreach(n => tacit.library.PluginPermissions.require("$id", n, Set.empty, reason))
        |  zubr.Decision.Allow
        |}
        |""".stripMargin

  def manifest(version: String): String =
    ujson.write(ujson.Obj(
      "schemaVersion" -> 1, "id" -> id, "name" -> "zubr commands", "version" -> version, "apiMode" -> "extend-core",
      "description" -> "Run system commands as cmd.<name>(...); each command requires permissions (FileRead, FileWrite, NetAccess, ...).",
      "entrypoint" -> ujson.Obj("preamble" -> "preamble.scala", "apiDocs" -> "api-docs.md")), indent = 2)

  /** @param classesDir the compiled generated source
   *  @param core       core's classes: a jar or a directory (only `zubr/` is taken)
   */
  def write(out: Path, classesDir: Path, core: Path, apiDocs: String, version: String): Unit =
    val entries = scala.collection.mutable.TreeMap.empty[String, Array[Byte]] // sorted: reproducible output
    def add(name: String, bytes: Array[Byte], from: String): Unit =
      require(!entries.contains(name), s"$name is in more than one input (last: $from)")
      entries(name) = bytes
    def addTree(dir: Path, from: String, keep: String => Boolean): Unit =
      Files.walk(dir).iterator.asScala.filter(Files.isRegularFile(_)).foreach { f =>
        val name = dir.relativize(f).iterator.asScala.mkString("/")
        if keep(name) then add(name, Files.readAllBytes(f), from)
      }
    val coreOnly = (n: String) => n.startsWith("zubr/")
    if Files.isDirectory(core) then addTree(core, "core", coreOnly)
    else
      val jf = JarFile(core.toFile)
      try jf.entries.asScala.filter(e => !e.isDirectory && coreOnly(e.getName)).foreach(e =>
          add(e.getName, jf.getInputStream(e).readAllBytes(), "core"))
      finally jf.close()
    addTree(classesDir, "generated classes", _ => true)
    add("tacit-plugin.json", manifest(version).getBytes("UTF-8"), "zubr")
    add("preamble.scala", preamble.getBytes("UTF-8"), "zubr")
    add("api-docs.md", apiDocs.getBytes("UTF-8"), "zubr")

    Files.createDirectories(out.toAbsolutePath.getParent)
    val tmp = Files.createTempFile(out.toAbsolutePath.getParent, ".zubr-plugin", ".jar")
    val jos = JarOutputStream(Files.newOutputStream(tmp))
    try
      for (name, bytes) <- entries do
        val e = JarEntry(name)
        e.setTime(0L) // reproducible
        jos.putNextEntry(e)
        jos.write(bytes)
        jos.closeEntry()
    finally jos.close()
    Files.move(tmp, out, java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE)
