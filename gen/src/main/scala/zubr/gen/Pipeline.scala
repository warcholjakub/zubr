package zubr.gen

import java.util.concurrent.{ConcurrentHashMap, Executors}
import scala.jdk.CollectionConverters.*
import scala.util.{Failure, Success, Try}

/** The gen pipeline shared by the CLI and `Debug`: scan PATH → resolve → define (cached) → overrides → source + docs. */
object Pipeline:
  /** `pathNotes`: PATH entries skipped (missing, not a directory, duplicates): normal on most machines, so the CLI
   *  shows them only with --verbose. `warnings`: everything worth showing every time. `kept`: the definitions
   *  actually generated (`defs` minus commands that had to be skipped).
   */
  final case class Output(defs: List[Definition], source: String, apiDocs: String, warnings: List[String],
      pathNotes: List[String] = Nil, kept: List[Definition] = Nil)

  /** Definitions for every command on `pathVar` (first match wins, like the shell). Saves the cache if given; a
   *  cache that cannot be saved is a warning (the next run starts cold), not a failure.
   *  Returns the definitions, warnings, and notes on skipped PATH entries.
   */
  def define(pathVar: String, cache: Option[DefCache], only: String => Boolean = _ => true,
      threads: Int = 8): (List[Definition], List[String], List[String]) =
    val xcrun = cache.fold(Resolver.xcrunFind)(c => c.xcrunFind(Resolver.xcrunFind))
    val scan  = PathScan.scan(pathVar)
    val tools = DyldInfo.extractor(xcrun)
    val r     = Resolver(xcrunFind = xcrun)
    val inf   = Infer(tools, cache = cache)
    val pool  = Executors.newFixedThreadPool(threads)
    val defs =
      try scan.found.filter(c => only(c.name)).map(c => pool.submit(() => inf.define(r.resolve(c.name, c.path)))).map(_.get())
      finally pool.shutdown()
    val saved = cache.flatMap(c => Try(c.save()).failed.toOption)
      .map(e => s"cannot save the definition cache ($e); the next run starts cold").toList
    val notes = tools.left.toOption.map(w => s"no analysis tools ($w): every uncatalogued binary is Unrestricted").toList
    (defs, notes ++ saved, scan.rejectedDirs.map((d, why) => s"PATH entry '$d' ignored: $why"))

  /** Errors (override problems, identifier clashes, selected names missing or impossible to generate) are fatal.
   *  `only`: just these command names (overrides for others are not reported as unused). `pin`: record each
   *  binary's sha256 (zubr.Pin); binaries this user cannot read (/usr/bin/sudo) stay unpinned, with one warning.
   */
  def run(pathVar: String, cache: Option[DefCache], overrides: Overrides,
      only: Option[Set[String]] = None, pin: Boolean = false): Either[List[String], Output] =
    val (defs, notes, pathNotes) = define(pathVar, cache, only.fold((_: String) => true)(s => s.contains))
    val missing = only.toList.flatMap(_ -- defs.map(_.exe.name)).sorted
    val unpinned = ConcurrentHashMap.newKeySet[String]()
    def pinOf(path: String): Option[String] =
      Try(Sha256.file(path)) match
        case Success(h) => Some(h)
        case Failure(_: java.io.IOException) => unpinned.add(path); None
        case Failure(e) => throw e
    for
      _                 <- if missing.isEmpty then Right(()) else Left(List(s"not on PATH: ${missing.mkString(", ")}"))
      (applied, unused) <- overrides.applyTo(defs)
      gen               <- Codegen.render(applied, if pin then pinOf else _ => None).left.map(List(_))
      unmade             = only.toList.flatMap(_ -- gen.kept.map(_.exe.name)).sorted
      _                 <- if unmade.isEmpty then Right(())
                           else Left(gen.warnings :+ s"selected but cannot be generated: ${unmade.mkString(", ")}")
    yield
      // Under --only an unused override is shown if it names a selected command, by name or by a path ending in it.
      def about(w: String, n: String) = w.startsWith(s"override '$n' ") || w.matches(s"override '/.*/\\Q$n\\E' .*")
      val unusedShown = only.fold(unused)(s => unused.filter(w => s.exists(n => about(w, n))))
      val unpinnedNote =
        if unpinned.isEmpty then Nil
        else
          val byPath = applied.map(d => Codegen.execPath(d.exe) -> d.exe.name).toMap
          List(s"not pinned (binary not readable): ${unpinned.asScala.toList.map(p => byPath.getOrElse(p, p)).sorted.mkString(", ")}")
      Output(applied, gen.source, ApiDocs.render(applied), notes ++ unusedShown ++ gen.warnings ++ unpinnedNote, pathNotes,
        gen.kept)
