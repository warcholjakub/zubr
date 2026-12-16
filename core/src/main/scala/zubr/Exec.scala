package zubr

import java.io.File
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path}
import java.util.concurrent.TimeUnit
import scala.annotation.tailrec

/** Spawns a binary by absolute path with a scrubbed environment, under the OS sandbox ([[Sandbox]]). Package-private:
 *  only generated commands and builders call it, so script code cannot run a binary without its permission.
 */
object Exec:
  val DefaultTimeoutMs: Long      = 120_000
  val DefaultMaxOutputBytes: Long = 64L * 1024 * 1024

  final class OutputLimitExceeded(msg: String) extends RuntimeException(msg)

  /** A command as the sandbox sees it.
   *  @param path        absolute path of the binary
   *  @param perms       the permission names it requires (from generated code, not from the caller's grant)
   *  @param spawns      fixed binaries it may exec besides itself
   *  @param execLimited whether, without Unrestricted, it may exec only `path` and `spawns` (false for scripts and for
   *                     commands that test executability, such as `which`)
   */
  private[zubr] final case class Target(path: String, perms: Set[String], spawns: List[String] = Nil,
      execLimited: Boolean = true):
    /** @param paths fixed binaries the command may exec
     *  @return this command, allowed to exec them too
     */
    def spawning(paths: String*): Target = copy(spawns = (spawns ++ paths).distinct)

    /** @return this command without the exec limit */
    def withoutExecLimit: Target = copy(execLimited = false)

    /** @param perm a permission name
     *  @return this command, also requiring it
     */
    def requiring(perm: String): Target = copy(perms = perms + perm)

    /** One process that also runs `c` (`find -exec`): it needs what both need, and may exec `c` and its helpers.
     *  @param c     the command run
     *  @param extra other fixed binaries run
     *  @return the union
     */
    def running(c: Target, extra: String*): Target =
      Target(path, perms ++ c.perms, (spawns ++ (c.path :: c.spawns) ++ extra).distinct, execLimited && c.execLimited)

  /** How generated code describes a command.
   *  @param path  absolute path of the binary
   *  @param perms the permission names it requires
   *  @return the command
   */
  private[zubr] def target(path: String, perms: String*): Target = Target(path, perms.toSet)

  private val wdLock = new Object
  @volatile private var workingDir: Option[File] = None

  /** Host only, once: the directory commands run in (e.g. capybaraclaw's session workdir); without it, the JVM's.
   *  @param dir an absolute path of an existing directory
   *  @throws IllegalArgumentException if `dir` is relative or not an existing directory
   *  @throws SecurityException when a directory was installed before
   */
  def installWorkingDir(dir: String): Unit =
    val f = File(dir)
    require(dir.startsWith("/"), s"zubr: working directory must be absolute: '$dir'")
    require(f.isDirectory, s"zubr: working directory is not an existing directory: '$dir'")
    wdLock.synchronized {
      if workingDir.isDefined then throw SecurityException("zubr: working directory already installed")
      workingDir = Some(f)
    }

  /** @return the directory the host installed, if any */
  private[zubr] def workingDirectory: Option[File] = workingDir

  private[zubr] def resetWorkingDirForTests(): Unit = wdLock.synchronized { workingDir = None }

  /** Whether path rules can be enforced here (macOS `sandbox-exec`).
   *  @return true on macOS with an executable `sandbox-exec`
   */
  def sandboxAvailable: Boolean = Sandbox.available

  /** Host only, once: commands run under the host's file rules for agent code (TACIT's syntax) instead of the
   *  library default, also denying mounts, `open`, Apple Events, terminals and (unless Unrestricted) UNIX sockets;
   *  without an OS sandbox they are refused. Known gap: `secret/x/..` tells whether `x` exists in a classified dir.
   *  @param classified    patterns commands may not read, write or execute
   *  @param readOnly      patterns commands may not write
   *  @param writableRoots if non-empty, the only places (plus system temp dirs) commands may write
   *  @throws IllegalArgumentException on a bad pattern or root
   *  @throws SecurityException when rules were installed before
   */
  def installPathRules(classified: Seq[String], readOnly: Seq[String], writableRoots: Seq[String] = Nil): Unit =
    Sandbox.installPathRules(classified, readOnly, writableRoots)

  /** Host only: whether [[installPathRules]] would accept these rules (check before starting a session).
   *  @param classified    patterns commands may not read, write or execute
   *  @param readOnly      patterns commands may not write
   *  @param writableRoots the only places commands may write, if non-empty
   *  @return Left with the reason, or Right
   */
  def checkPathRules(classified: Seq[String], readOnly: Seq[String], writableRoots: Seq[String]): Either[String, Unit] =
    Sandbox.checkPathRules(classified, readOnly, writableRoots)

  // Fixed-arity overloads: a vararg of capabilities trips capture checking ("Local any ... leaks").
  // Each evidence comes with the permission it stands for: checked at runtime (P is erased).

  /** Runs a command after checking that the caller's grant is live and covers `an`.
   *  @param t    the command
   *  @param args its arguments
   *  @param o    timeout, stdin, directory
   *  @param a    the caller's evidence
   *  @param an   the permission `a` stands for
   *  @return the command's result
   */
  private[zubr] def run(t: Target, args: Seq[String], o: ExecOptions, a: Has[Perm], an: String): Result =
    a.check(an); run(t, args, o)

  /** As above, for two permissions.
   *  @param t    the command
   *  @param args its arguments
   *  @param o    timeout, stdin, directory
   *  @param a    evidence for `an`
   *  @param an   a permission name
   *  @param b    evidence for `bn`
   *  @param bn   a permission name
   *  @return the command's result
   */
  private[zubr] def run(t: Target, args: Seq[String], o: ExecOptions, a: Has[Perm], an: String, b: Has[Perm],
      bn: String): Result =
    a.check(an); b.check(bn); run(t, args, o)

  /** As above, for three permissions.
   *  @param t    the command
   *  @param args its arguments
   *  @param o    timeout, stdin, directory
   *  @param a    evidence for `an`
   *  @param an   a permission name
   *  @param b    evidence for `bn`
   *  @param bn   a permission name
   *  @param c    evidence for `cn`
   *  @param cn   a permission name
   *  @return the command's result
   */
  private[zubr] def run(t: Target, args: Seq[String], o: ExecOptions, a: Has[Perm], an: String, b: Has[Perm],
      bn: String, c: Has[Perm], cn: String): Result =
    a.check(an); b.check(bn); c.check(cn); run(t, args, o)

  /** As above, for four permissions (generated code checks a fifth or sixth itself).
   *  @param t    the command
   *  @param args its arguments
   *  @param o    timeout, stdin, directory
   *  @param a    evidence for `an`
   *  @param an   a permission name
   *  @param b    evidence for `bn`
   *  @param bn   a permission name
   *  @param c    evidence for `cn`
   *  @param cn   a permission name
   *  @param d    evidence for `dn`
   *  @param dn   a permission name
   *  @return the command's result
   */
  private[zubr] def run(t: Target, args: Seq[String], o: ExecOptions, a: Has[Perm], an: String, b: Has[Perm],
      bn: String, c: Has[Perm], cn: String, d: Has[Perm], dn: String): Result =
    a.check(an); b.check(bn); c.check(cn); d.check(dn); run(t, args, o)

  /** Runs a command (callers checked the evidence): the root check, the OS sandbox for this command, the limits.
   *  @param t              the command
   *  @param args           its arguments
   *  @param o              timeout, stdin, directory
   *  @param maxOutputBytes output (stdout + stderr) beyond which the command is killed
   *  @return the command's result, with a hint appended when the default sandbox probably refused it
   *  @throws IllegalArgumentException when `o.cwd` is not an existing directory (or one the rules hide)
   *  @throws SecurityException        when the sandbox refuses the command (see [[Sandbox.argv]])
   */
  private[zubr] def run(t: Target, args: Seq[String], o: ExecOptions, maxOutputBytes: Long = DefaultMaxOutputBytes): Result =
    RootCheck.ensureNotRootOnce()
    val rules = Sandbox.rulesNow()
    val dir   = directoryFor(o, rules)
    val r     = spawnArgv(Sandbox.argv(t, args, rules), t.path, o.timeoutMs, maxOutputBytes, o.stdin, dir)
    Sandbox.withHint(r, rules)

  /** The directory a command runs in; one the rules hide from commands is reported like a missing one.
   *  @param o     the command's options
   *  @param rules the rules the command runs under
   *  @return `o.cwd` (relative: against the working directory), else the installed working directory
   *  @throws IllegalArgumentException when `o.cwd` is not an existing directory, or one the rules hide
   */
  private def directoryFor(o: ExecOptions, rules: Option[Sandbox.Rules]): Option[File] = o.cwd.map { c =>
    val f = if c.startsWith("/") then File(c) else File(workingDir.getOrElse(File(sys.props("user.dir"))), c)
    require(!Sandbox.hides(rules, f) && f.isDirectory, s"zubr: cwd is not an existing directory: '$c'")
    f
  }.orElse(workingDir)

  /** Runs `path args` without the root check or a sandbox (RootCheck's `id -u`, the sandbox self-test).
   *  @param path           absolute path of the binary
   *  @param args           its arguments
   *  @param timeoutMs      time limit
   *  @param maxOutputBytes output limit
   *  @return its result
   */
  private[zubr] def spawn(path: String, args: Seq[String], timeoutMs: Long, maxOutputBytes: Long): Result =
    spawnArgv(path :: args.toList, path, timeoutMs, maxOutputBytes, None, workingDir)

  /** Spawns `argv` with only `PATH=/usr/bin:/bin` in its environment (config files found through HOME and other
   *  variables can add effects), and kills it and its descendants on timeout, output overflow or any error. stdin:
   *  /dev/null, or the given text from a temp file only this user can read, deleted afterwards.
   *  @param argv           what to spawn
   *  @param what           the command, for messages
   *  @param timeoutMs      time limit
   *  @param maxOutputBytes output limit
   *  @param stdin          text for stdin, or None for /dev/null
   *  @param dir            directory to run in, or None for the JVM's
   *  @return the result
   */
  private def spawnArgv(argv: List[String], what: String, timeoutMs: Long, maxOutputBytes: Long,
      stdin: Option[String], dir: Option[File]): Result =
    val pb = new ProcessBuilder(argv*)
    dir.foreach(d => pb.directory(d))
    val env = pb.environment()
    env.clear()
    env.put("PATH", "/usr/bin:/bin")
    // Both streams go to files: no pipe-buffer deadlock, no reader threads; size is polled for the limit.
    val out = Files.createTempFile("zubr", ".out")
    try
      val err = Files.createTempFile("zubr", ".err")
      try
        // written inside the try, so a failed write leaves no file behind
        val in = stdin.map(_ => Files.createTempFile("zubr", ".in"))
        try
          for f <- in; s <- stdin do Files.write(f, s.getBytes(UTF_8))
          pb.redirectInput(ProcessBuilder.Redirect.from(in.fold(new File("/dev/null"))(_.toFile)))
          pb.redirectOutput(out.toFile).redirectError(err.toFile)
          val p = pb.start()
          try
            waitBounded(p, what, timeoutMs, maxOutputBytes, () => Files.size(out) + Files.size(err))
            // Same rule whether the overflow was seen while running or only after exit: deterministic.
            if Files.size(out) + Files.size(err) > maxOutputBytes then
              throw OutputLimitExceeded(s"zubr: $what produced more than $maxOutputBytes bytes of output")
            Result(p.exitValue(), read(out, maxOutputBytes), read(err, maxOutputBytes))
          catch
            case e: InterruptedException =>
              Thread.currentThread().interrupt()
              throw e
          finally
            if p.isAlive then killTree(p) // any exit path that leaves the child running (incl. I/O errors) kills it
        finally in.foreach(Files.deleteIfExists)
      finally Files.deleteIfExists(err)
    finally Files.deleteIfExists(out)

  /** Waits for exit; throws on timeout or output overflow (the caller kills the process). Any positive `timeoutMs`
   *  works, `Long.MaxValue` included.
   *  @param p         the process
   *  @param path      the command, for messages
   *  @param timeoutMs time limit, milliseconds
   *  @param max       output limit, bytes
   *  @param size      the output's size so far
   *  @throws RuntimeException    on timeout
   *  @throws OutputLimitExceeded on output overflow
   */
  private def waitBounded(p: Process, path: String, timeoutMs: Long, max: Long, size: () => Long): Unit =
    val start = System.nanoTime()
    val limit = TimeUnit.MILLISECONDS.toNanos(timeoutMs) // Long.MaxValue instead of a negative overflow
    @tailrec def poll(): Unit =
      val leftMs = (limit - (System.nanoTime() - start)) / 1_000_000
      if leftMs <= 0 then throw RuntimeException(s"zubr: $path timed out after ${timeoutMs}ms")
      val done = p.waitFor(math.min(leftMs, 50), TimeUnit.MILLISECONDS)
      if !done && size() > max then
        throw OutputLimitExceeded(s"zubr: $path produced more than $max bytes of output; killed")
      if !done then poll()
    poll()

  /** Kills the process and every descendant still attached to it (snapshot first: children may reparent). */
  private def killTree(p: Process): Unit =
    val descendants = p.descendants().toArray
    descendants.foreach(_.asInstanceOf[ProcessHandle].destroyForcibly())
    p.destroyForcibly()

  /** Reads at most `max` bytes (callers already rejected larger output); malformed UTF-8 becomes U+FFFD
   *  instead of throwing after the command ran.
   */
  private def read(f: Path, max: Long): String =
    val in = Files.newInputStream(f)
    try String(in.readNBytes(math.min(max, Int.MaxValue - 8).toInt), UTF_8)
    finally in.close()
