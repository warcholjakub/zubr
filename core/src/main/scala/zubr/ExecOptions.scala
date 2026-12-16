package zubr

/** How a command runs: its time limit, stdin and directory. Every command and builder `run()` takes one as a context
 *  parameter with a default, e.g. `given ExecOptions = ExecOptions(timeoutMs = 10_000)` for a whole scope. A
 *  directory does not widen the sandbox.
 *  @param timeoutMs how long the command may run before it and its descendants are killed (milliseconds, > 0)
 *  @param stdin     text the command reads on stdin (UTF-8); None: /dev/null
 *  @param cwd       the directory it runs in (absolute, or relative to the working directory; must exist when the
 *                   command starts); None: the working directory
 */
final case class ExecOptions(timeoutMs: Long = Exec.DefaultTimeoutMs, stdin: Option[String] = None,
    cwd: Option[String] = None):
  require(timeoutMs > 0, s"zubr: timeoutMs must be positive, not $timeoutMs")
  require(cwd.forall(_.nonEmpty), "zubr: cwd must not be empty")

/** Explicit companion so safe-mode agent code may construct options. */
@caps.assumeSafe
object ExecOptions:
  /** No options in scope: the default timeout, stdin from /dev/null, the working directory. */
  val Default: ExecOptions = ExecOptions()
