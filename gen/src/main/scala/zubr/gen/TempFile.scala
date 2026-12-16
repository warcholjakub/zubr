package zubr.gen

import java.io.{File, IOException}
import java.nio.file.{Files, Path}
import java.util.concurrent.atomic.AtomicLong

/** Fresh, empty temp files, distinct across threads AND processes: each process claims its own directory with
 *  `File.mkdir` (exclusive) and numbers its files inside it. On Scala Native `Files.createTempFile` hands one file
 *  to concurrent callers and `Random` is seeded from the clock, so neither is enough.
 */
private[gen] final class TempDir(base: Path, rnd: scala.util.Random, clock: () => Long = () => System.nanoTime()):
  private val counter = AtomicLong()

  /** This process's directory name, unique among live claimants of `base` (also used for other per-process names). */
  lazy val id: String =
    if !Files.isDirectory(base) then
      throw IOException(s"zubr: the temp directory $base does not exist (check TMPDIR)")
    Iterator.continually(s"zubr-${java.lang.Long.toHexString(rnd.nextLong() ^ clock())}")
      .take(1000).find(n => File(base.toFile, n).mkdir())
      .getOrElse(throw IOException(s"zubr: cannot create a directory in $base (check TMPDIR)"))

  private lazy val dir: Path =
    val d = base.resolve(id)
    d.toFile.deleteOnExit() // emptied by the callers, removed at exit
    d

  def fresh(prefix: String, suffix: String): Path =
    Files.createFile(dir.resolve(s"$prefix-${counter.incrementAndGet()}$suffix"))

private[zubr] object TempFile:
  private lazy val shared = TempDir(Path.of(System.getProperty("java.io.tmpdir")), scala.util.Random())
  def fresh(prefix: String, suffix: String): Path = shared.fresh(prefix, suffix)
  /** Unique among this user's running zubr processes: for temp names next to a file being replaced. */
  def processId: String = shared.id
