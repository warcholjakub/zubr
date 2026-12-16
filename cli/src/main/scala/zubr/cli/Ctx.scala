package zubr.cli

import java.io.File
import java.nio.file.Path

/** Everything the CLI touches outside its own process, injectable for tests.
 *
 *  @param env           environment; PATH decides which commands are generated (and where scala-cli is found)
 *  @param cache         definition cache file; None = `~/Library/Caches/zubr/…`
 *  @param scalaCliExtra extra scala-cli options (tests pass `--server=false`: no Bloop daemon left behind)
 *  @param runRoot       where `run` keeps its per-script output and the shared commands jars; None =
 *                       `~/Library/Caches/zubr/run`
 *  @param capture       runs a helper build (the commands jar) whose output is shown only when it fails
 */
final case class Ctx(
    env: Map[String, String],
    cwd: Path,
    euid: () => Long,
    out: String => Unit,
    err: String => Unit,
    spawn: Ctx.Spawn,
    cache: Option[Path] = None,
    scalaCliExtra: List[String] = Nil,
    runRoot: Option[Path] = None,
    capture: Ctx.Spawn = Ctx.captureSpawn):
  def path: String = env.getOrElse("PATH", "")

object Ctx:
  /** Runs `cmd` in `dir` and returns its exit code; output goes to the terminal or to the given sink. */
  type Spawn = (List[String], Path, String => Unit) => Int

  /** The real terminal: the script gets stdin/stdout/stderr. */
  val inheritSpawn: Spawn = (cmd, dir, _) =>
    ProcessBuilder(cmd*).directory(dir.toFile).inheritIO().start().waitFor()

  /** stdin from /dev/null, stdout+stderr line by line into the sink: the default [[Ctx.capture]] (helper builds such
   *  as the commands jar, whose output is shown only when they fail), and tests' stand-in for the terminal.
   */
  val captureSpawn: Spawn = (cmd, dir, sink) =>
    val p = ProcessBuilder(cmd*).directory(dir.toFile).redirectErrorStream(true)
      .redirectInput(ProcessBuilder.Redirect.from(File("/dev/null"))).start()
    val src = scala.io.Source.fromInputStream(p.getInputStream)(using lenientUtf8)
    try src.getLines().foreach(sink) finally src.close()
    p.waitFor()

  /** UTF-8 that replaces what it cannot decode: a throw would leave the helper running unwatched.
   *  @return a fresh codec (a [[scala.io.Codec]] is mutable; the shared `Codec.UTF8` stays as it is)
   */
  private def lenientUtf8: scala.io.Codec =
    scala.io.Codec(java.nio.charset.StandardCharsets.UTF_8)
      .onMalformedInput(java.nio.charset.CodingErrorAction.REPLACE)
      .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPLACE)

  /** `ZUBR_CACHE`: the definition cache file (default `~/Library/Caches/zubr/…`), e.g. one kept by CI. */
  def system(): Ctx =
    Ctx(sys.env, Path.of("").toAbsolutePath, () => zubr.RootCheck.currentEuid(), println(_), System.err.println(_), inheritSpawn,
      cache = sys.env.get("ZUBR_CACHE").filter(_.nonEmpty).map(Path.of(_)))
