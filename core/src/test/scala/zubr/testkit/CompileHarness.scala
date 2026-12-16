package zubr.testkit

import dotty.tools.dotc.Main
import dotty.tools.dotc.core.Contexts.Context
import dotty.tools.dotc.interfaces.{CompilerCallback, SimpleReporter, Diagnostic => IDiagnostic}
import dotty.tools.dotc.reporting.{Diagnostic, Reporter}

import java.io.{ByteArrayOutputStream, File}
import java.net.URLClassLoader
import java.nio.file.{Files, Path}
import scala.collection.mutable.ListBuffer

/** Result of compiling one snippet: `errors` holds the compiler's messages verbatim. */
final case class Compiled(ok: Boolean, errors: List[String], outDir: Path, libDirs: List[Path] = Nil)

/** A Scala 3 compiler the harness can drive. */
sealed trait Engine:
  def name: String
  /** Classpath for compiling user code against core (standard library + core classes). */
  def userClasspath: List[String]
  /** Returns the error messages; empty = success. */
  def compile(args: List[String]): List[String]

object Engine:
  /** The build's own compiler (3.9.0), in-process from the test classpath. */
  object Host extends Engine:
    val name = "host"
    def userClasspath: List[String] = List(System.getProperty("java.class.path"))

    private final class Collect extends Reporter:
      val errors = ListBuffer.empty[String]
      def doReport(dia: Diagnostic)(using Context): Unit =
        if dia.level == IDiagnostic.ERROR then errors += dia.message

    def compile(args: List[String]): List[String] =
      val rep = Collect()
      Main.process(args.toArray, rep)
      rep.errors.toList

  /** The compiler agents' code is compiled with (capybaraclaw's nightly), isolated in its own class loader.
   *  Only the version-stable `dotty.tools.dotc.interfaces` API is shared with the test JVM (as sbt/zinc do).
   */
  final class Isolated(val name: String, compilerJars: List[String], libraryJars: List[String]) extends Engine:
    private val coreClasses: String =
      Path.of(classOf[zubr.Perm].getProtectionDomain.getCodeSource.getLocation.toURI).toString

    def userClasspath: List[String] = libraryJars :+ coreClasses

    private val shared = classOf[SimpleReporter].getClassLoader
    private val parent = new ClassLoader(ClassLoader.getPlatformClassLoader):
      override def loadClass(n: String, resolve: Boolean): Class[?] =
        if n.startsWith("dotty.tools.dotc.interfaces.") then shared.loadClass(n) else super.loadClass(n, resolve)
    private val loader =
      URLClassLoader(
        compilerJars.filterNot(j => Path.of(j).getFileName.toString.startsWith("scala3-interfaces"))
          .map(j => Path.of(j).toUri.toURL).toArray,
        parent)
    private val driver  = loader.loadClass("dotty.tools.dotc.Main$").getField("MODULE$").get(null)
    private val process = driver.getClass.getMethod("process", classOf[Array[String]], classOf[SimpleReporter], classOf[CompilerCallback])

    def compile(args: List[String]): List[String] =
      val errors = ListBuffer.empty[String]
      val rep: SimpleReporter = d => if d.level == IDiagnostic.ERROR then errors += d.message
      process.invoke(driver, args.toArray, rep, null)
      errors.toList

  lazy val agent: Engine =
    def cp(p: String) = Option(System.getProperty(p)).filter(_.nonEmpty)
      .getOrElse(sys.error(s"missing -D$p (set by build.sbt)")).split(File.pathSeparator).toList
    Isolated(s"agent ${System.getProperty("zubr.agent.version")}", cp("zubr.agent.compiler.cp"), cp("zubr.agent.library.cp"))

  /** Engine for compile-or-fail verdicts: the agent compiler unless -Dzubr.test.compiler=host. */
  lazy val target: Engine = if System.getProperty("zubr.test.compiler", "agent") == "host" then Host else agent

/** Compile-or-fail harness: compiles snippets against core and reports the outcome instead of failing the build.
 *  Verdicts come from `Engine.target` (by default the compiler that compiles agent code in capybaraclaw).
 */
object CompileHarness:
  val cc: List[String]   = List("-language:experimental.captureChecking")
  val safe: List[String] = cc :+ "-language:experimental.safe"

  /** Compiles `code` with `flags` against core plus `extra` sources (e.g. a fixture standing in for generated
   *  code), which are compiled once per engine like the trusted library they stand for: with capture checking,
   *  never in safe mode, in their own file (so the snippet gains no package-private access).
   */
  def compile(code: String, flags: List[String] = cc, extra: List[String] = Nil, engine: Engine = Engine.target): Compiled =
    val libDirs = extra.map(compileLib(_, engine))
    val dir     = Files.createTempDirectory("zubr-ct")
    val src     = dir.resolve("Snippet.scala")
    Files.writeString(src, code)
    compileFiles(List(src.toString), flags, libDirs, dir, engine)

  private val libCache = scala.collection.concurrent.TrieMap.empty[(String, String), Path]

  private def compileLib(code: String, engine: Engine): Path =
    libCache.getOrElseUpdate((engine.name, code), {
      val dir = Files.createTempDirectory("zubr-lib")
      val src = dir.resolve("Lib.scala")
      Files.writeString(src, code)
      val c = compileFiles(List(src.toString), cc, Nil, dir, engine)
      if !c.ok then throw IllegalStateException(s"fixture does not compile with ${engine.name}: ${c.errors}")
      c.outDir
    })

  private def compileFiles(srcs: List[String], flags: List[String], libDirs: List[Path], dir: Path, engine: Engine): Compiled =
    val out    = Files.createDirectory(dir.resolve("out"))
    val cp     = (engine.userClasspath ++ libDirs.map(_.toString)).mkString(File.pathSeparator)
    val errors = engine.compile(flags ++ List("-color:never", "-classpath", cp, "-d", out.toString) ++ srcs)
    Compiled(errors.isEmpty, errors, out, libDirs)

  /** Compiles with the target engine (the verdict), then — to execute on this JVM's standard library — compiles
   *  again with the host compiler and runs `Main.main`, returning its stdout. `Left(errors)` if the target rejects it.
   */
  def run(code: String, flags: List[String] = cc, extra: List[String] = Nil): Either[List[String], String] =
    val verdict = compile(code, flags, extra)
    if !verdict.ok then Left(verdict.errors)
    else
      val c = if Engine.target == Engine.Host then verdict else compile(code, flags, extra, Engine.Host)
      if !c.ok then Left(c.errors.map("host: " + _))
      else
        val urls   = (c.outDir :: c.libDirs).map(_.toUri.toURL).toArray
        val loader = URLClassLoader(urls, getClass.getClassLoader)
        val buf    = ByteArrayOutputStream()
        Console.withOut(buf) {
          loader.loadClass("Main").getMethod("main", classOf[Array[String]]).invoke(null, Array.empty[String])
        }
        Right(buf.toString)

  /** Reads a test resource as text (fixtures). */
  def resource(name: String): String =
    val in = getClass.getResourceAsStream(name)
    require(in != null, s"missing test resource $name")
    try String(in.readAllBytes()) finally in.close()
