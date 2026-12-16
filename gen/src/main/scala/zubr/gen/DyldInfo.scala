package zubr.gen

import java.io.{File, IOException}
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path}
import java.util.concurrent.TimeUnit
import scala.collection.concurrent.TrieMap
import scala.collection.mutable

/** Static import extraction. */
trait Extractor:
  /** Imports of the executable at `resolved` (a realpath), including non-OS dylibs transitively. */
  def imports(resolved: String): Either[String, Imports]

object DyldInfo:
  final case class Image(dylibs: Set[String], rpaths: List[String], imports: Set[String])

  /** OS libraries are opaque: not descended into; their APIs are judged by Rules' tables. */
  private val osLibs = List("/System/Library/Frameworks/", "/System/Library/PrivateFrameworks/", "/usr/lib/libSystem",
    "/usr/lib/libobjc", "/usr/lib/libc++", "/usr/lib/swift/")
  private val MaxImages = 500

  private val Header  = """^(\S.*) \[[A-Za-z0-9_]+\]:$""".r
  private val Section = """^\s+-(linked_dylibs|imports|rpaths):$""".r
  private val Attrs   = """^\s+attributes\s+load path$""".r
  private val Import  = """^\s+(?:0x[0-9A-Fa-f]+\s+)?(\S+)(?:\s+\[[^\]]*\])*\s+\(from [^)]*\)(?:\s+\S.*)?$""".r
  private val Dylib   = """^\s+(?:[a-z][a-z-]*(?:,[a-z-]+)*\s+)?([/@].*?)\s*$""".r
  private val Rpath   = """^\s+(\S.*?)\s*$""".r

  /** Parses `dyld_info -linked_dylibs -imports` output; arch sections are unioned. Any line it does not
   *  recognise is an error: a warning may mean a partial import list (fail closed).
   */
  def parse(out: String): Either[String, Image] =
    val dylibs  = mutable.LinkedHashSet.empty[String]
    val rpaths  = mutable.LinkedHashSet.empty[String]
    val imports = mutable.Set.empty[String]
    var section = Option.empty[String]
    var headers = 0
    val bad =
      out.linesIterator.filter(_.trim.nonEmpty).find { line =>
        line match
          case Header(_)  => headers += 1; section = None; false
          case Section(s) => section = Some(s); headers == 0
          case _ =>
            section match
              case Some("linked_dylibs") =>
                line match
                  case Attrs()  => false
                  case Dylib(p) => dylibs += p; false
                  case _        => true
              case Some("imports") =>
                line match
                  case Import(s) => imports += s; false
                  case _         => true
              case Some("rpaths") =>
                line match
                  case Rpath(p) => rpaths += p; false
                  case _        => true
              case _ => true
      }
    bad match
      case Some(l)            => Left(s"unexpected dyld_info output: ${l.trim.take(200)}")
      case None if headers == 0 => Left(s"no dyld_info sections: ${out.trim.take(200)}")
      case None               => Right(Image(dylibs.toSet, rpaths.toList, imports.toSet))

  /** Candidate paths for a load command path (dyld's `@` prefixes). */
  def expand(p: String, loaderDir: String, exeDir: String, rpaths: List[String]): List[String] =
    if p.startsWith("@executable_path/") then List(exeDir + p.stripPrefix("@executable_path"))
    else if p.startsWith("@loader_path/") then List(loaderDir + p.stripPrefix("@loader_path"))
    else if p.startsWith("@rpath/") then
      rpaths.filterNot(_.startsWith("@rpath")).flatMap(rp => expand(rp, loaderDir, exeDir, Nil)).map(_ + p.stripPrefix("@rpath"))
    else List(p)

  /** The real `dyld_info` via `xcrun --find` — never the /usr/bin shim, which pops up the Command Line Tools
   *  installer when they are missing. Left ⇒ every non-curated Mach-O falls back to Unrestricted.
   */
  def extractor(xcrunFind: String => Either[String, String] = Resolver.xcrunFind): Either[String, Extractor] =
    xcrunFind("dyld_info") match
      case Left(err) => Left(s"Xcode Command Line Tools missing (xcrun --find dyld_info: $err)")
      case Right(tool) if Files.isExecutable(Path.of(tool)) &&
          MachO.linkedDylibs(Path.of(tool)).exists(!_.contains(MachO.XcselectDylib)) => Right(DyldInfoExtractor(tool))
      case Right(tool) => Left(s"dyld_info at $tool is not usable (missing, unreadable or itself a shim)")

  private[gen] def isOs(p: String) = osLibs.exists(p.startsWith)

  private final class DyldInfoExtractor(tool: String) extends Extractor:
    private val images = TrieMap.empty[String, Either[String, Image]]

    private def image(path: String): Either[String, Image] = images.getOrElseUpdate(path, run(path))

    private def run(path: String): Either[String, Image] =
      val out = TempFile.fresh("zubr-dyld", ".out")
      try
        val pb = ProcessBuilder(tool, "-linked_dylibs", "-imports", path)
        pb.environment().clear()
        pb.environment().put("PATH", "/usr/bin:/bin")
        pb.redirectInput(ProcessBuilder.Redirect.from(File("/dev/null")))
        pb.redirectErrorStream(true).redirectOutput(out.toFile) // stderr too: warnings must fail the parse
        val p = pb.start()
        try
          if !p.waitFor(60, TimeUnit.SECONDS) then Left(s"dyld_info timed out on $path")
          else
            val text = Files.readString(out, UTF_8)
            if p.exitValue() != 0 then Left(s"dyld_info exit ${p.exitValue()}: ${text.trim.take(200)}") else parse(text)
        finally if p.isAlive then p.destroyForcibly()
      catch case e: IOException => Left(e.toString)
      finally Files.deleteIfExists(out)

    def imports(resolved: String): Either[String, Imports] =
      for
        main <- image(resolved)
        ents <- MachO.entitlements(Path.of(resolved)).left.map(e => s"entitlements: $e")
      yield
        val exeDir     = Path.of(resolved).getParent.toString
        val closure    = mutable.Map.empty[String, String]
        val dylibs     = mutable.Set.empty[String]
        val unresolved = mutable.ListBuffer.empty[String]
        val rpaths     = mutable.ListBuffer.from(main.rpaths.flatMap(expand(_, exeDir, exeDir, Nil)))
        val seen       = mutable.Set(resolved)
        val queue      = mutable.Queue.from(main.dylibs.map(_ -> exeDir))
        while queue.nonEmpty do
          val (lib, loaderDir) = queue.dequeue()
          if isOs(lib) then dylibs += lib
          else
            val found = expand(lib, loaderDir, exeDir, rpaths.toList).find(c =>
              Files.isRegularFile(Path.of(c)) || ((c.startsWith("/usr/lib/") || c.startsWith("/System/")) && !c.contains("/../")))
            found match
              case None => unresolved += lib
              case Some(c) =>
                val real = Resolver.realpath(c).getOrElse(c) // shared-cache-only libraries have no file
                if seen.add(real) then
                  if seen.size > MaxImages then unresolved += s"$lib (more than $MaxImages images)"
                  else
                    image(real) match
                      case Left(err) => unresolved += s"$lib: $err"
                      case Right(img) =>
                        dylibs += real
                        img.imports.foreach(s => closure.getOrElseUpdate(s, real))
                        val dir = Path.of(real).getParent.toString
                        rpaths ++= img.rpaths.flatMap(expand(_, dir, exeDir, Nil))
                        queue ++= img.dylibs.map(_ -> dir)
        Imports(main.imports, closure.toMap, dylibs.toSet, ents, unresolved.toList)
