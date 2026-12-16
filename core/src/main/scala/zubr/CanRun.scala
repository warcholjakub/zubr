package zubr

import scala.annotation.implicitNotFound

/** Marker for generated command objects, so they can be passed as values (e.g. `find -exec`). */
trait Command

/** Evidence that command C may run here, with the same `Has` requirements as the command, so passing `cmd.rm`
 *  demands what calling it demands. A plain value that captures the evidence, not a capability (a
 *  `SharedCapability` subclass would be a fresh root and would not fit `^{p1}`).
 */
@implicitNotFound("${C} cannot be passed here: its required permissions are not granted in this scope.")
sealed abstract class CanRun[C]:
  /** The command as the sandbox sees it: whoever runs it (find) needs what it requires.
   *  @return its binary, permissions and helpers
   */
  private[zubr] def target: Exec.Target
  private[zubr] def check(): Unit

object CanRun:
  private final class Impl[C](val target: Exec.Target, chk: () => Unit) extends CanRun[C]:
    private[zubr] def check(): Unit = chk()

  /** For generated code only (emitted into package zubr). Under the "honest mistakes" threat model,
   *  user code declaring `package zubr` to call this is out of scope.
   *  @param target the command
   *  @param chk    the liveness check of the evidence it captured
   *  @return the evidence
   */
  private[zubr] def make[C](target: Exec.Target, chk: () => Unit): CanRun[C]^{chk} = new Impl[C](target, chk)
