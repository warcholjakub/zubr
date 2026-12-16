package zubr

/** The host approver's answer. Explicit, so a host bug (e.g. a callback that just returns) cannot mean "allow". */
enum Decision:
  case Allow
  case Deny(reason: String)

/** Host-only: the embedding application (scala-cli adapter, capybaraclaw) installs the approval hook.
 *  NOT `@caps.assumeSafe`, so safe-mode (agent) code cannot reach it.
 */
object Approvals:
  /** Receives permission names and the agent's reason. An exception thrown by the approver also denies:
   *  it propagates to the agent unchanged (e.g. TACIT's "waiting for the user") and the body does not run.
   */
  type Approver = (List[String], String) => Decision

  private val lock = new Object
  @caps.unsafe.untrackedCaptures @volatile private var approver: Option[Approver] = None

  /** Install once: a second install is refused so the approver cannot be swapped later. */
  def install(f: Approver): Unit =
    import caps.unsafe.unsafeAssumePure
    lock.synchronized {
      if approver.isDefined then throw SecurityException("zubr: approver already installed")
      approver = Some(f.unsafeAssumePure)
    }

  private[zubr] def ask(names: List[String], reason: String): Unit =
    approver match
      case None => throw SecurityException(s"zubr: permission ${names.mkString(" & ")} denied: no approver installed")
      case Some(a) =>
        val d = a(names, reason)
        if d == null then throw SecurityException(s"zubr: permission ${names.mkString(" & ")} denied: approver returned null")
        d match
          case Decision.Allow     => ()
          case Decision.Deny(why) => throw SecurityException(s"zubr: permission ${names.mkString(" & ")} denied: $why")

  /** Package-private (unreachable from user code under the threat model); tests need a fresh approver. */
  private[zubr] def resetForTests(): Unit = lock.synchronized { approver = None }

/** Agent-facing request (TACIT-style): agent code can only ASK; the host's approver decides at runtime. */
@caps.assumeSafe
object Agent:
  /** The constructor is private to `Agent`: even code that declares `package zubr` cannot mint a
   *  Requester whose names (shown to the approver) differ from P. `requestPermissions` is the only way in.
   */
  final class Requester[P <: Perm] @scala.annotation.publicInBinary private[Agent] (names: List[String]):
    def apply[T](reason: String)(body: Has[P] ?=> T): T =
      Approvals.ask(names, reason)
      Caps.withGrant[P, T](names)(body)

  /** `Agent.requestPermissions[FileWrite]("clean build dir") { cmd.rm(...) }`. P must be a concrete permission. */
  inline def requestPermissions[P <: Perm]: Requester[P] = new Requester[P](PermNames.of[P])
