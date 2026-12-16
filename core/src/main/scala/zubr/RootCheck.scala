package zubr

/** Command definitions assume an ordinary user (e.g. `rm` is FileWrite, not "can delete
 *  anything on the system"), so zubr refuses to run as root. Checked once, before the first command runs
 *  (`Exec.run`), and by the adapters at startup.
 */
object RootCheck:
  /** Effective uid (what the kernel checks), via `id -u` — the JDK only exposes the real uid. */
  def currentEuid(): Long =
    val r = Exec.spawn("/usr/bin/id", Seq("-u"), timeoutMs = 10_000, maxOutputBytes = 1024)
    r.stdout.trim.toLongOption.filter(_ => r.ok)
      .getOrElse(throw SecurityException(s"zubr: cannot determine the effective uid (id -u: ${r.exitCode} ${r.stderr.trim})"))

  def ensureNotRoot(uid: Long = currentEuid()): Unit =
    if uid == 0L then
      throw SecurityException("zubr refuses to run as root: command permissions assume an ordinary user")

  @volatile private var checked = false

  private[zubr] def ensureNotRootOnce(): Unit =
    if !checked then
      ensureNotRoot()
      checked = true
