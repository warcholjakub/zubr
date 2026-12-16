package zubr

/** The one place where permissions are minted; not `@caps.assumeSafe`, so agent code goes through
 *  `Agent.requestPermissions`. Capture checking rejects most leaks of the evidence at compile time; the known
 *  gaps (LazyList, threads/futures, `Any`, safe-mode `caps.unsafe` before 3.10.0) are caught at runtime instead.
 */
object Caps:
  /** Runs `body` with fresh evidence for `names`, revoked when the block ends (normally or not). */
  private[zubr] def withGrant[P <: Perm, T](names: List[String])(body: Has[P] ?=> T): T =
    val g = new Grant(names.toSet)
    try body(using g) finally g.revoke()

  /** `Caps.grant[FileRead & NetAccess] { ... }`; P must be a concrete permission (the `ValidPerm` gate). Keep it
   *  one non-inline method with an ordinary `body`: an inline body lets leaks compile, and a two-step `grant[P]`
   *  makes scalac name the wrong missing permission. `using null` for `ValidPerm` is refused at runtime.
   */
  def grant[P <: Perm](using v: ValidPerm[P])[T](body: Has[P] ?=> T): T =
    if v == null then
      throw SecurityException("zubr: Caps.grant needs its compile-time permission check: do not pass ValidPerm explicitly")
    withGrant[P, T](v.names)(body)
