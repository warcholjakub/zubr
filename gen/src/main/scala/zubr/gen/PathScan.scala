package zubr.gen

import java.io.IOException
import java.nio.file.{Files, Path}
import scala.jdk.CollectionConverters.*

final case class Candidate(name: String, path: String)
final case class Shadowed(name: String, path: String, by: String)

/** Result of walking PATH. `rejectedDirs` and `skippedNames` carry a reason, for diagnostics. */
final case class Scan(
    found: List[Candidate],
    shadowed: List[Shadowed],
    rejectedDirs: List[(String, String)],
    skippedNames: List[(String, String)]
)

/** The executables on PATH, first match wins (like the shell). */
object PathScan:
  def scan(pathVar: String): Scan =
    val found    = scala.collection.mutable.LinkedHashMap.empty[String, String]
    val shadowed = List.newBuilder[Shadowed]
    val rejected = List.newBuilder[(String, String)]
    val skipped  = List.newBuilder[(String, String)]
    val seenDirs = scala.collection.mutable.Map.empty[String, String]
    for entry <- pathVar.split(":", -1) do
      if entry.isEmpty then rejected += entry -> "empty entry (would mean the current directory)"
      else if !entry.startsWith("/") then rejected += entry -> "relative entry (depends on the current directory)"
      else
        val dir = Path.of(entry)
        Resolver.realpath(entry).filterOrElse(_ => Files.isDirectory(dir), "not a directory") match
          case Left(_) => rejected += entry -> "not a directory"
          case Right(real) if seenDirs.contains(real) =>
            rejected += entry -> s"duplicate of ${seenDirs(real)}"
          case Right(real) =>
            seenDirs(real) = entry
            listNames(dir) match
              case Left(err) => rejected += entry -> s"cannot list: $err"
              case Right(names) =>
                for n <- names do
                  val p = dir.resolve(n)
                  if Files.isRegularFile(p) && Files.isExecutable(p) then
                    badName(n) match
                      case Some(why) => skipped += p.toString -> why
                      case None =>
                        found.get(n) match
                          case Some(first) => shadowed += Shadowed(n, p.toString, first)
                          case None        => found(n) = p.toString
    Scan(found.toList.map(Candidate(_, _)), shadowed.result(), rejected.result(), skipped.result().map((p, w) =>
      Path.of(p).getFileName.toString -> w))

  /** Scan, then resolve every candidate. */
  def entries(pathVar: String, resolver: Resolver = Resolver()): List[Exe] =
    scan(pathVar).found.map(c => resolver.resolve(c.name, c.path))

  private def badName(n: String): Option[String] =
    if n.contains('$') then Some("contains '$'")
    else if n.contains('/') then Some("contains '/'")
    else if n.exists(c => c.isControl) then Some("contains a control character")
    else if n.startsWith("-") then Some("starts with '-'")
    else None

  private def listNames(dir: Path): Either[String, List[String]] =
    try
      val s = Files.list(dir)
      try Right(s.iterator.asScala.map(_.getFileName.toString).toList.sorted)
      finally s.close()
    catch case e: IOException => Left(e.toString)
