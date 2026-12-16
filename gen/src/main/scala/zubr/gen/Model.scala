package zubr.gen

/** A permission requirement, as data. Names match the marker traits in zubr core (zubr.FileRead, ...). */
enum Req:
  case FileRead, FileWrite, NetAccess, ProcessControl, DesktopRead, DesktopWrite, Unrestricted

object Req:
  /** Unrestricted absorbs everything; otherwise the set is kept as is (no other implication). */
  def normalize(rs: Set[Req]): Set[Req] = if rs(Unrestricted) then Set(Unrestricted) else rs

  /** Does holding `have` satisfy `need`? */
  def covers(have: Set[Req], need: Set[Req]): Boolean = have(Unrestricted) || need.subsetOf(have)

  def parse(s: String): Either[String, Req] =
    values.find(_.toString == s).toRight(
      if s == "Network" then "permission 'Network' was renamed to NetAccess (Network clashes with tacit.library.Network)"
      else s"unknown permission '$s' (expected one of ${values.mkString(", ")})")

/** Where a command's requirements came from (provenance shown in generated docs). */
enum Origin:
  /** Hand-written catalog entry; `source` says why it needs its permissions. */
  case Curated(source: String)
  /** Static analysis; `evidence` = symbols / flags that drove the result. */
  case Inferred(evidence: List[String])
  /** Could not analyse (script, unreadable, unresolved shim, missing tools) ⇒ Unrestricted. */
  case Fallback(reason: String)
  /** Operator override file changed the previous requirements. */
  case Override(previous: Set[Req], file: String)

enum ExeKind:
  case MachO
  case Script(interpreter: String)
  case Unreadable
  /** Could not tell what actually runs (unresolvable xcrun shim, hop loop, malformed Mach-O) ⇒ Unrestricted. */
  case Unresolved(reason: String)
  case Other

/** One resolution step from the PATH entry towards what actually runs. */
enum Hop:
  case Symlink(to: String)
  /** Xcode shim (links libxcselect): runs `xcrun --find basename(argv0)`. */
  case XcrunShim(to: String)
  /** `/bin/sh` execs the shell named by `/private/var/select/sh`. */
  case ShTrampoline(to: String)
  /** Shell script whose only command is `exec /abs/path "$@"`. */
  case ShellWrapper(to: String)

/** One executable as the PATH scan found it. `invoked` is what we exec; `resolved` is the realpath / shim
 *  target, used for identity (catalog matching, cache keys); `via` lists the hops in between.
 */
final case class Exe(name: String, invoked: String, resolved: String, kind: ExeKind, via: List[Hop] = Nil)

/** The final decision for one executable.
 *  @param builder    a typed builder in core
 *  @param spawns     fixed binaries it execs (curated); the sandbox lets it exec only these and itself
 *  @param probesExec it tests which files are executable (`which`, `test -x`), so its exec is not limited
 */
final case class Definition(exe: Exe, reqs: Set[Req], origin: Origin, builder: Option[String] = None,
    spawns: List[String] = Nil, probesExec: Boolean = false)
