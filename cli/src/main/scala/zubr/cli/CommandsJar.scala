package zubr.cli

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, StandardCopyOption}
import java.nio.file.attribute.FileTime
import scala.jdk.CollectionConverters.*
import scala.util.{Failure, Success, Try}
import zubr.gen.{Sha256, TempFile}

/** `zubr run`'s generated commands compiled once into a jar shared by every script with the same commands. The jar is
 *  named by the sha256 of what its classes depend on (the source, the compile options, core's content) and moved into
 *  place once built; on any failure the caller compiles the source with the script instead.
 */
private[cli] object CommandsJar:
  /** Bump when the jar's layout or the key's parts change. */
  private val Format = "1"

  private val Day = 24L * 3600 * 1000

  /** A jar's name without `.jar`: `commands-` and the first 32 hex digits of its [[fingerprint]]. */
  private val Key = "commands-[0-9a-f]{32}"

  /** Names of what zubr writes into the jars directory: the only files [[cleanup]] deletes. */
  private val JarName  = s"$Key\\.jar".r
  private val UsedName = s"$Key\\.jar\\.used".r
  private val TmpName  = s"\\.$Key-.+\\.tmp\\.jar".r

  /** The jar for `source`, built first if there is none yet.
   *  @param ctx         messages, how the build runs (`capture`)
   *  @param scalaCli    scala-cli
   *  @param source      the generated Commands.scala
   *  @param compileArgs scala-cli options the classes depend on (`--scala`, `-O ...`, core's `--jar`/`--dep`)
   *  @param otherArgs   scala-cli options that do not change the classes (`--server=false`)
   *  @param workspace   scala-cli's workspace (and working directory) for the build
   *  @param jars        where the jars live (created if needed)
   *  @param verbose     show scala-cli's output when the build fails
   *  @return the jar, or None when it could not be built (a message says so)
   */
  def obtain(ctx: Ctx, scalaCli: Path, source: Path, compileArgs: List[String], otherArgs: List[String],
      workspace: Path, jars: Path, verbose: Boolean): Option[Path] =
    Try { Files.createDirectories(jars).resolve(s"commands-${fingerprint(source, compileArgs).take(32)}.jar") } match
      case Failure(e) =>
        ctx.err(s"zubr run: cannot use the commands cache ($e); compiling them with the script instead")
        None
      case Success(jar) =>
        val ready =
          if Files.isRegularFile(jar) then Some(jar)
          else build(ctx, scalaCli, source, compileArgs, otherArgs, workspace, verbose, jar)
        ready.foreach { j => Try(markUsed(j)); Try(cleanup(jars)) }
        ready

  /** sha256 over everything the classes depend on.
   *  @param source      the generated source
   *  @param compileArgs scala-cli options that shape the classes; each `--jar` also by its content
   *  @return the key, hex
   */
  private[cli] def fingerprint(source: Path, compileArgs: List[String]): String =
    val jars  = compileArgs.sliding(2).collect { case List("--jar", p) => content(Path.of(p)) }.toList
    val parts = List(Format, Sha256.file(source.toString)) ++ compileArgs ++ jars
    Sha256.bytes(parts.mkString("\u0000").getBytes(UTF_8))

  /** What identifies a class path entry's content.
   *  @param p a jar, or a directory of classes (core in a development build)
   *  @return the jar's sha256, or each file's relative path and sha256; the path itself if it is neither
   */
  private def content(p: Path): String =
    if Files.isDirectory(p) then
      val all = Files.walk(p)
      try all.iterator.asScala.filter(Files.isRegularFile(_))
          .map(f => s"${p.relativize(f)}=${Sha256.file(f.toString)}").toList.sorted.mkString("\n")
      finally all.close()
    else if Files.isRegularFile(p) then Sha256.file(p.toString)
    else p.toString

  /** Builds `jar` from `source`; a failure is reported in one line (scala-cli's output with `verbose`).
   *  @param ctx         the context
   *  @param scalaCli    scala-cli
   *  @param source      the generated source
   *  @param compileArgs scala-cli options the classes depend on
   *  @param otherArgs   other scala-cli options
   *  @param workspace   scala-cli's workspace and working directory
   *  @param verbose     show scala-cli's output on failure
   *  @param jar         where the jar goes
   *  @return the jar, or None
   */
  private def build(ctx: Ctx, scalaCli: Path, source: Path, compileArgs: List[String], otherArgs: List[String],
      workspace: Path, verbose: Boolean, jar: Path): Option[Path] =
    // a per-process name: UUID.randomUUID needs SecureRandom, which Scala Native lacks
    val tmp = jar.resolveSibling(s".${jar.getFileName.toString.stripSuffix(".jar")}-${TempFile.processId}.tmp.jar")
    val out = StringBuilder()
    val cmd = List(scalaCli.toString, "--power", "package", "--library", source.toString) ++ compileArgs ++ otherArgs ++
      List("--workspace", workspace.toString, "-o", tmp.toString, "--force")
    ctx.err("zubr run: compiling the commands once (scripts with the same commands reuse them)")
    val ran   = Try(ctx.capture(cmd, workspace, l => out.append(l).append('\n')))
    val shown = if verbose then s":\n${out.toString.trim}" else " (--verbose shows scala-cli's output)"
    // Left: what went wrong, and what to add to the message (scala-cli's output, where it ran)
    val result: Either[(String, String), Path] = ran match
      case Failure(e)                              => Left((s"could not run scala-cli: $e", ""))
      case Success(code) if code != 0              => Left((s"scala-cli exit $code", shown))
      case Success(_) if !Files.isRegularFile(tmp) => Left(("scala-cli wrote no jar", shown))
      case Success(_) =>
        Try(Files.move(tmp, jar, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)) match
          case Success(_) => Right(jar)
          case Failure(e) => Left((s"could not move the jar into place: $e", ""))
    result match
      case Right(j) => Some(j)
      case Left((what, why)) =>
        Try(Files.deleteIfExists(tmp))
        ctx.err(s"zubr run: could not precompile the commands ($what); compiling them with the script instead$why")
        None

  /** Records that `jar` was used now, in its `.used` file.
   *  @param jar the jar
   */
  private def markUsed(jar: Path): Unit =
    val used = jar.resolveSibling(jar.getFileName.toString + ".used")
    if !Files.exists(used) then Files.createFile(used)
    Files.setLastModifiedTime(used, FileTime.fromMillis(System.currentTimeMillis()))

  /** Deletes jars (and their `.used`) no run used for 30 days, `.used` files whose jar is gone, and builds left over
   *  for a day. Only names zubr writes ([[JarName]], [[UsedName]], [[TmpName]]); best effort.
   *  @param dir the jar directory
   *  @param now the current time (milliseconds since the epoch)
   */
  private[cli] def cleanup(dir: Path, now: Long = System.currentTimeMillis()): Unit =
    def age(p: Path) = now - Files.getLastModifiedTime(p).toMillis
    val all   = Files.list(dir)
    val files = try all.iterator.asScala.toList finally all.close()
    for f <- files do
      val n = f.getFileName.toString
      if JarName.matches(n) then
        val used = f.resolveSibling(n + ".used")
        if age(if Files.exists(used) then used else f) > 30 * Day then
          Files.deleteIfExists(f); Files.deleteIfExists(used)
      else if UsedName.matches(n) then
        if !Files.exists(f.resolveSibling(n.stripSuffix(".used"))) then Files.deleteIfExists(f)
      else if TmpName.matches(n) && age(f) > Day then Files.deleteIfExists(f)
