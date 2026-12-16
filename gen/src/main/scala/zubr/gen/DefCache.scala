package zubr.gen

import java.io.IOException
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, StandardCopyOption}
import java.nio.file.attribute.FileTime
import java.util.concurrent.TimeUnit
import scala.collection.concurrent.TrieMap
import scala.util.Try

/** Persistent cache of inferred definitions and xcrun answers. An entry is reused only while the rules version, OS
 *  build, developer dir, the binary's stamp and every non-OS dylib in its closure are unchanged (it must never
 *  under-approximate). Failed analyses are not cached; a new file earlier on an @rpath search list goes unnoticed.
 */
final class DefCache private (file: Path, osBuild: String, developerDir: String,
    xcrun: TrieMap[String, Either[String, String]], defs: TrieMap[String, DefCache.Entry]):
  import DefCache.*

  def xcrunFind(underlying: String => Either[String, String])(tool: String): Either[String, String] =
    xcrun.getOrElseUpdate(tool, underlying(tool))

  /** xcrun failures that may not happen next time (Resolver.xcrunFind: timeout, I/O): memoised for this run
   *  only, never saved; "unable to find utility" is an answer about the developer dir and is saved.
   */
  private def transient(e: String) = e == "timed out" || e.startsWith("java.")

  private def key(name: String, resolved: String) = s"$name\u0000$resolved"

  def lookup(name: String, resolved: String): Option[(Set[Req], List[String])] =
    defs.get(key(name, resolved)).filter(e => stamp(resolved).contains(e.stamp) && e.deps.forall((p, s) => stamp(p).contains(s)))
      .map(e => (e.reqs, e.evidence))

  def store(name: String, resolved: String, imp: Imports, reqs: Set[Req], evidence: List[String]): Unit =
    val depPaths = imp.dylibs.toList.filterNot(DyldInfo.isOs).filter(p => Files.isRegularFile(Path.of(p))).sorted
    val deps     = depPaths.map(p => p -> stamp(p))
    for s <- stamp(resolved) if deps.forall(_._2.isDefined) do
      defs(key(name, resolved)) = Entry(s, deps.map((p, st) => p -> st.get), reqs, evidence)

  /** Atomic replace: a crash mid-write leaves the old cache, never a truncated one. */
  def save(): Unit =
    Files.createDirectories(file.getParent)
    val json = ujson.Obj(
      "format"       -> Format,
      "rulesVersion" -> Rules.version,
      "osBuild"      -> osBuild,
      "developerDir" -> developerDir,
      "xcrun"        -> ujson.Obj.from(xcrun.toList.filterNot((_, a) => a.left.exists(transient)).sortBy(_._1)
                          .map((t, a) => t -> a.fold(e => ujson.Obj("error" -> e), ujson.Str(_)))),
      "defs"         -> ujson.Obj.from(defs.toList.sortBy(_._1).map((k, e) => k -> e.toJson))
    )
    // a per-process name (TempFile.processId): two zubr processes never share a temp file, even on Scala Native
    val tmp = file.resolveSibling(s"${file.getFileName}.${TempFile.processId}.tmp")
    try
      Files.writeString(tmp, json.render(), UTF_8)
      Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    finally Files.deleteIfExists(tmp)

object DefCache:
  private val Format = 2 // 2: stamps carry ctime and device; older caches are discarded

  /** ctime too: an in-place rewrite of the same size can restore mtime, not ctime. */
  final case class Stamp(size: Long, mtimeNs: Long, inode: Long, ctimeNs: Long, dev: Long)
  final case class Entry(stamp: Stamp, deps: List[(String, Stamp)], reqs: Set[Req], evidence: List[String]):
    def toJson: ujson.Value = ujson.Obj(
      "stamp"    -> st(stamp),
      "deps"     -> ujson.Arr.from(deps.map((p, s) => ujson.Obj("path" -> p, "stamp" -> st(s)))),
      "reqs"     -> ujson.Arr.from(reqs.toList.sortBy(_.ordinal).map(r => ujson.Str(r.toString))),
      "evidence" -> ujson.Arr.from(evidence.map(ujson.Str(_))))

  private def st(s: Stamp) = ujson.Arr(s.size.toDouble, s.mtimeNs.toString, s.inode.toString, s.ctimeNs.toString, s.dev.toString)
  private def unst(v: ujson.Value) =
    Stamp(v(0).num.toLong, v(1).str.toLong, v(2).str.toLong, v(3).str.toLong, v(4).str.toLong)

  def stamp(p: String): Option[Stamp] =
    Try {
      val path = Path.of(p)
      val a = Files.readAttributes(path, classOf[java.nio.file.attribute.BasicFileAttributes])
      Stamp(a.size, a.lastModifiedTime.to(TimeUnit.NANOSECONDS), keyField(a.fileKey, "ino", 10), FileStat.ctimeNs(path),
        keyField(a.fileKey, "dev", 16))
    }.toOption

  /** The file key prints as "(dev=<hex>,ino=<decimal>)" on the JVM and on Scala Native; the "unix:" attribute view,
   *  which has these directly, exists only on the JVM (on Native every stamp failed, silently disabling the cache).
   */
  private def keyField(key: AnyRef, name: String, radix: Int): Long =
    s"$name=([0-9a-fA-F]+)".r.findFirstMatchIn(String.valueOf(key)).map(m => java.lang.Long.parseUnsignedLong(m.group(1), radix))
      .getOrElse(throw IOException(s"no $name in file key $key"))

  /** Loads `file` if its header matches; otherwise (missing, corrupt, other OS build/dev dir/rules) starts empty. */
  def open(file: Path, osBuild: String, developerDir: String): DefCache =
    val xcrun = TrieMap.empty[String, Either[String, String]]
    val defs  = TrieMap.empty[String, Entry]
    Try(ujson.read(Files.readString(file, UTF_8))).toOption
      .filter(j => Try(j("format").num == Format && j("rulesVersion").num == Rules.version && j("osBuild").str == osBuild &&
        j("developerDir").str == developerDir).getOrElse(false))
      .foreach { j =>
        Try {
          val x = j("xcrun").obj.map((t, a) => t -> (a match { case ujson.Str(s) => Right(s); case o => Left(o("error").str) }))
          val d = j("defs").obj.map((k, e) => k -> Entry(unst(e("stamp")),
            e("deps").arr.toList.map(dep => dep("path").str -> unst(dep("stamp"))),
            e("reqs").arr.map(r => Req.parse(r.str).fold(err => throw IllegalArgumentException(err), identity)).toSet,
            e("evidence").arr.map(_.str).toList))
          (x, d)
        }.foreach { (x, d) => xcrun ++= x; defs ++= d } // all or nothing: a half-read cache is discarded
      }
    DefCache(file, osBuild, developerDir, xcrun, defs)

  /** `~/Library/Caches/zubr/defs-v<rules>.json` with this machine's OS build and developer dir. */
  def default(): DefCache =
    val home = Path.of(System.getProperty("user.home"))
    at(home.resolve(s"Library/Caches/zubr/defs-v${Rules.version}.json"))

  /** A cache stored in `file`, keyed to this machine's OS build and developer dir. */
  def at(file: Path): DefCache = open(file, osBuild(), developerDir())

  private[gen] def osBuild(): String =
    Try {
      val plist = Files.readString(Path.of("/System/Library/CoreServices/SystemVersion.plist"))
      """<key>ProductBuildVersion</key>\s*<string>([^<]+)</string>""".r.findFirstMatchIn(plist).get.group(1)
    }.getOrElse("unknown-" + System.getProperty("os.version"))

  private[gen] def developerDir(): String =
    List("/var/db/xcode_select_link", "/private/var/select/developer_dir")
      .flatMap(p => Resolver.realpath(p).toOption).headOption.getOrElse("none")
