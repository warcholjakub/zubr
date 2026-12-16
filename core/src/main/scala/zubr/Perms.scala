package zubr

import scala.annotation.implicitNotFound

// Permissions are PURE phantom marker traits: never instantiated, never capabilities.
// Implication = marker subtyping (only Unrestricted <: everything) + covariance of Has.
// The only capability in the library is the evidence `Has[+P]`.

sealed trait Perm
sealed trait FileRead extends Perm
sealed trait FileWrite extends Perm
sealed trait NetAccess extends Perm
/** Signalling / inspecting other processes (kill, pkill, ps, top). */
sealed trait ProcessControl extends Perm
/** Reading the user's desktop session: clipboard, screen. */
sealed trait DesktopRead extends Perm
/** Acting on the user's desktop session: clipboard, notifications, speech. */
sealed trait DesktopWrite extends Perm
/** Shells, interpreters, unknown executables. The only implication in the taxonomy: implies everything. */
sealed trait Unrestricted extends FileRead, FileWrite, NetAccess, ProcessControl, DesktopRead, DesktopWrite

/** Evidence that permission P is granted in this scope. A command needs one `Has[X]` per required permission;
 *  `Has[A & B] <: Has[A]` by covariance, so one grant of an intersection satisfies several requirements.
 */
@implicitNotFound("Missing permission ${P}. Scripts: Caps.grant[${P}] { ... }. Agents: Agent.requestPermissions[${P}](\"why\") { ... }")
sealed abstract class Has[+P <: Perm] extends caps.SharedCapability:
  /** Throws unless this grant is still live and covers `need` (a permission name such as "FileWrite").
   *  `P` is erased: a type pattern (`case h: Has[Unrestricted]`, accepted even in safe mode with only a warning)
   *  can widen the static type, so every use also checks the runtime set of granted names.
   */
  private[zubr] def check(need: String): Unit

/** The only implementation of `Has` (must live in this file: `Has` is sealed). Minted by `Caps.grant` and
 *  `Agent.requestPermissions`, with the names their compile-time gate (PermNames) computed.
 */
private[zubr] final class Grant(names: Set[String]) extends Has[Nothing]:
  @volatile private var live = true
  private[zubr] def check(need: String): Unit =
    if !live then throw new IllegalStateException("zubr: permission used after its grant scope ended")
    if !names(need) && !names("Unrestricted") then
      throw new SecurityException(
        s"zubr: this grant covers ${names.toList.sorted.mkString(" & ")}, not $need " +
          s"(was the evidence widened with a type pattern?); request $need explicitly")
  private[zubr] def revoke(): Unit = live = false

/** Pure result data — never a java.lang.Process. */
final case class Result(exitCode: Int, stdout: String, stderr: String):
  def ok: Boolean = exitCode == 0

/** Explicit companion so safe-mode agent code may construct and pattern-match results. */
@caps.assumeSafe
object Result
