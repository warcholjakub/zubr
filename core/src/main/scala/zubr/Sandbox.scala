package zubr

import java.io.File
import java.nio.file.{Files, Path}
import java.util.concurrent.atomic.AtomicReference

/** The OS sandbox (macOS `sandbox-exec`) commands run under: the JVM's rules (the host's, the library default, or
 *  none) plus rules derived from the permissions each command requires. Host patterns use TACIT's glob syntax; their
 *  translation to SBPL regexes only errs towards denying more. Configure the default before the first command.
 */
object Sandbox:
  /** Lets commands also write in `dirs` (`zubr run --allow-write DIR`). Before the first command, without host rules.
   *  @param dirs absolute paths of existing directories
   *  @throws IllegalArgumentException for a directory that cannot be a writable root
   *  @throws SecurityException after the first command or under host rules
   */
  def allowWrite(dirs: String*): Unit =
    dirs.foreach(writableVariants) // IllegalArgumentException now, not at the first command
    configure("allowWrite")(s => s.copy(extraWritable = s.extraWritable ++ dirs))

  /** Runs commands without a sandbox (`zubr run --no-sandbox`), e.g. where none exists. Before the first command,
   *  without host rules.
   *  @throws SecurityException after the first command or under host rules
   */
  def off(): Unit = configure("off")(_.copy(off = true))

  /** Lets commands read, but not write or run, these [[DefaultSecrets]] (`zubr run --allow-read NAME`), e.g. `.ssh`
   *  for git over ssh. Before the first command, without host rules.
   *  @param secrets entries of [[DefaultSecrets]]
   *  @throws IllegalArgumentException for a name that is not in [[DefaultSecrets]]
   *  @throws SecurityException after the first command or under host rules
   */
  def allowRead(secrets: String*): Unit =
    secrets.foreach(checkSecret)
    configure("allowRead")(s => s.copy(readableSecrets = s.readableSecrets ++ secrets))

  /** Credential stores commands never read, write or run under the library default. A name matches any path
   *  component; `~/` is the home directory. `.env` variants are listed one by one: `.env.*` would match `.env.example`.
   */
  val DefaultSecrets: List[String] =
    List(".ssh", ".gnupg", ".env", ".env.local", ".env.*.local", ".env.production", ".env.development", ".env.test",
      ".env.staging", ".netrc", ".npmrc", ".pypirc", ".docker", ".kube", ".aws", ".azure",
      ".gcloud", ".git-credentials", ".pgpass", ".vault-token", ".terraform.d",
      "~/.config/gh", "~/.config/gcloud", "~/.config/git/credentials", "~/.terraformrc", "~/.cargo/credentials",
      "~/.cargo/credentials.toml", "~/Library/Keychains")

  private[zubr] val Exe = "/usr/bin/sandbox-exec"

  /** Rules fixed for this JVM's commands.
   *  @param profile profile lines (without the version and default lines)
   *  @param params  values of the `(param "KEY")` the lines name
   *  @param host    set by the host (else the library default)
   *  @param hidden  regexes of the classified paths (see [[hides]])
   */
  private[zubr] final case class Rules(profile: String, params: List[(String, String)], host: Boolean,
      hidden: List[String] = Nil)

  /** What commands run under: not decided yet, no sandbox, or fixed rules. */
  private enum Fixed:
    case Undecided
    case Off
    case On(rules: Rules)

  private final case class State(
      host: Option[Rules] = None,
      off: Boolean = false,
      extraWritable: Vector[String] = Vector.empty,
      readableSecrets: Vector[String] = Vector.empty,
      fixed: Fixed = Fixed.Undecided)

  private val lock  = new Object
  private val state = AtomicReference(State())

  /** Where commands may always write: system temp dirs (the child has no TMPDIR) and devices. */
  private[zubr] val alwaysWritable: List[String] = List("/private/tmp", "/private/var/tmp", "/dev")

  /** Terminals: a command could type into the operator's (TIOCSTI) or fake a prompt there; none needs one. */
  private[zubr] val noTerminals: String = """(deny file-read* file-write* file-ioctl (regex #"^/dev/(tty|ttys[0-9]+|pty|ptmx|cu\.|console)"))"""

  /** UNIX sockets, under host rules, for a command with NetAccess that is not Unrestricted: the daemons behind them
   *  act outside the sandbox. The system resolver stays reachable.
   */
  private[zubr] val noUnixSockets: String =
    """(deny network-outbound (remote unix-socket))
      |(allow network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))""".stripMargin

  /** A command without NetAccess: no network at all, UNIX sockets included. */
  private[zubr] val noNetwork: String = "(deny network*)"

  /** A command without FileWrite: no writes but its standard streams and the null device. */
  private[zubr] val noWrites: String =
    """(deny file-write* (require-not (require-any (literal "/dev/null") (literal "/dev/dtracehelper") (literal "/dev/stdout") (literal "/dev/stderr") (subpath "/dev/fd"))))"""

  /** A command without ProcessControl: signals only to itself and its children (`(target others)` denies nothing). */
  private[zubr] val noSignals: List[String] =
    List("(deny signal)", "(allow signal (target self))", "(allow signal (target children))")

  /** Whether path rules can be enforced here (macOS `sandbox-exec`).
   *  @return true on macOS with an executable `sandbox-exec`
   */
  private[zubr] def available: Boolean =
    System.getProperty("os.name", "").startsWith("Mac") && File(Exe).canExecute

  // ---- the rules for the JVM ----

  /** Host only, once: rules mirroring the host's file rules (see [[Exec.installPathRules]]).
   *  @param classified    patterns commands may not read, write or execute
   *  @param readOnly      patterns commands may not write
   *  @param writableRoots if non-empty, the only places (plus [[alwaysWritable]]) commands may write
   *  @throws IllegalArgumentException on a bad pattern or root
   *  @throws SecurityException when rules were installed before
   */
  private[zubr] def installPathRules(classified: Seq[String], readOnly: Seq[String], writableRoots: Seq[String]): Unit =
    val r = rules(classified, readOnly, writableRoots, host = true)
    lock.synchronized {
      val s = state.get
      if s.host.isDefined then throw SecurityException("zubr: path rules already installed")
      state.set(s.copy(host = Some(r), fixed = Fixed.On(r)))
    }

  /** Whether [[installPathRules]] would accept these rules.
   *  @param classified    patterns commands may not read, write or execute
   *  @param readOnly      patterns commands may not write
   *  @param writableRoots the only places commands may write, if non-empty
   *  @return Left with the reason, or Right
   */
  private[zubr] def checkPathRules(classified: Seq[String], readOnly: Seq[String], writableRoots: Seq[String]): Either[String, Unit] =
    try { rules(classified, readOnly, writableRoots, host = true); Right(()) }
    catch case e: IllegalArgumentException => Left(String.valueOf(e.getMessage))

  /** The rules for commands from now on, or None for no sandbox. The first call fixes them. System properties (set
   *  by `zubr run`): `zubr.sandbox=off`, `zubr.sandbox.allowWrite=DIR:DIR`, `zubr.sandbox.allowRead=NAME:NAME`.
   *  @return the fixed rules
   *  @throws IllegalArgumentException on a bad property (nothing is fixed then)
   */
  private[zubr] def rulesNow(): Option[Rules] = lock.synchronized {
    val s = state.get
    s.fixed match
      case Fixed.On(r) => Some(r)
      case Fixed.Off   => None
      case Fixed.Undecided =>
        val off = sys.props.get("zubr.sandbox") match
          case None | Some("on") => s.off
          case Some("off")       => true
          case Some(v)           => throw IllegalArgumentException(s"zubr: zubr.sandbox must be 'on' or 'off', not '$v'")
        val r = Option.unless(off)(defaultRules(s))
        state.set(s.copy(fixed = r.fold(Fixed.Off)(Fixed.On(_))))
        r
  }

  /** Tests only: no rules, nothing fixed (the self-test verdict stays). */
  private[zubr] def resetForTests(): Unit = lock.synchronized { state.set(State()) }

  /** Applies `f` to the configuration of the library default, if it may still change.
   *  @param what the public operation, for messages
   *  @param f    the change
   *  @throws SecurityException when the host installed rules or the rules are already fixed
   */
  private def configure(what: String)(f: State => State): Unit = lock.synchronized {
    val s = state.get
    if s.host.isDefined then
      throw SecurityException(s"zubr: Sandbox.$what refused: the host installed its own rules for commands")
    if s.fixed != Fixed.Undecided then
      throw SecurityException(s"zubr: Sandbox.$what must come before the first command (the rules are fixed from then on)")
    state.set(f(s))
  }

  /** Values of a ':'-separated system property.
   *  @param name the property
   *  @return its non-empty entries
   */
  private def listProp(name: String): List[String] =
    sys.props.get(name).toList.flatMap(_.split(File.pathSeparator)).filter(_.nonEmpty)

  /** @param s a name
   *  @throws IllegalArgumentException unless `s` is one of [[DefaultSecrets]]
   */
  private def checkSecret(s: String): Unit =
    require(DefaultSecrets.contains(s),
      s"zubr: '$s' is not one of Sandbox.DefaultSecrets (${DefaultSecrets.mkString(" ")}); only those can be made readable")

  /** The library default: write only in the working directory and temp dirs, none of [[DefaultSecrets]]. A bad
   *  property throws before any note is printed.
   *  @param s the configuration before the first command
   *  @return the rules
   */
  private def defaultRules(s: State): Rules =
    val cwd      = Exec.workingDirectory.map(_.getPath).getOrElse(sys.props("user.dir"))
    val readProp = listProp("zubr.sandbox.allowRead")
    readProp.foreach(checkSecret)
    val home = sys.props("user.home")
    val (roots, notes) =
      defaultRoots(cwd, sys.props("java.io.tmpdir"), s.extraWritable ++ listProp("zubr.sandbox.allowWrite"), home)
    // a readable secret stays read-only: allowing a read never allows replacing a key
    val (readable, secret) = DefaultSecrets.partition((s.readableSecrets ++ readProp).toSet)
    def expand(n: String) = if n.startsWith("~/") then s"$home/${n.drop(2)}" else n
    val r = rules(secret.map(expand), readable.map(expand), roots, host = false)
    notes.foreach(n => System.err.println(n))
    r

  /** Writable roots of the library default, and notes for the user. The working directory and the JVM temp dir are
   *  left out when they are or contain the home directory, unless asked for explicitly; a root that cannot be one is
   *  left out with a note.
   *  @param cwd    the working directory
   *  @param tmpDir the JVM's temp dir
   *  @param extra  directories asked for explicitly
   *  @param home   the user's home directory
   *  @return the roots, and notes to print
   */
  private[zubr] def defaultRoots(cwd: String, tmpDir: String, extra: Seq[String], home: String): (List[String], List[String]) =
    def canon(p: String)  = unfirm(File(unfirm(p)).getCanonicalPath)
    val homeC    = canon(home)
    val explicit = extra.map(canon).toSet
    def unlessHome(p: String, what: String): Either[String, String] =
      val c = canon(p)
      if (c == "/" || c == homeC || homeC.startsWith(c + "/")) && !explicit(c) then
        Left(s"zubr: commands may not write in the $what $p: it is or contains your home directory. " +
          "Allow the directory you mean with zubr run --allow-write DIR (or Sandbox.allowWrite(DIR)).")
      else Right(unfirm(p))
    val (homeNotes, kept) =
      (List(unlessHome(cwd, "working directory"), unlessHome(tmpDir, "JVM temp dir")) ++ extra.map(e => Right(unfirm(e))))
        .partitionMap(identity)
    val (badNotes, roots) = kept.distinct.filterNot(r => canon(r) == "/").partitionMap { r =>
      try { writableVariants(r); Right(r) }
      catch case e: IllegalArgumentException =>
        Left(s"zubr: commands may not write in $r: ${String.valueOf(e.getMessage).stripPrefix("requirement failed: ")}")
    }
    (roots, homeNotes ++ badNotes)

  /** The rules for the JVM: profile lines, with writable roots as params.
   *  @param classified    patterns: no read, write or exec
   *  @param readOnly      patterns: no write
   *  @param writableRoots if non-empty, the only places (plus [[alwaysWritable]]) where anything may be written
   *  @param host          set by the host: also deny the deputies (mounts, `open`, Apple Events, terminals)
   *  @return the rules
   *  @throws IllegalArgumentException on a bad pattern or root
   */
  private[zubr] def rules(classified: Seq[String], readOnly: Seq[String], writableRoots: Seq[String], host: Boolean): Rules =
    val cls = classified.map(normalize)
    val ro  = readOnly.map(normalize)
    (cls ++ ro).foreach(validate)
    val rootParams = writableRoots.flatMap(writableVariants).distinct.zipWithIndex.map((r, i) => s"ZUBR_ROOT$i" -> r).toList
    def deny(ops: String, regexes: Seq[String]) = regexes.distinct.map(r => s"""(deny $ops (regex #"$r"))""")
    val writeOnlyIn =
      if rootParams.isEmpty then Nil
      else
        val allowed = rootParams.map((k, _) => s"""(subpath (param "$k"))""") ++ alwaysWritable.map(r => s"""(subpath "$r")""")
        List(s"(deny file-write* (require-not (require-any ${allowed.mkString(" ")})))")
    val deputyRules =
      if host then List("(deny file-mount file-mount-update)", "(deny lsopen)", "(deny appleevent-send)", noTerminals)
      else Nil
    val hidden = cls.flatMap(regexes).distinct.toList
    val lines = deputyRules ++ writeOnlyIn ++
      deny("file-read* file-write* process-exec*", hidden) ++
      deny("file-write*", ro.flatMap(regexes)) ++
      deny("file-write*", (cls ++ ro).filter(_.startsWith("/")).flatMap(ancestorRegexes))
    Rules(lines.mkString("\n"), rootParams, host, hidden)

  /** Whether a classified pattern covers `f` (as given or resolved, with or without the firmlink prefix), so that
   *  commands may not see it at all. The regexes use only syntax Java reads as Seatbelt does.
   *  @param rules the JVM's rules (None: no sandbox, nothing hidden)
   *  @param f     an absolute path
   *  @return whether a classified pattern covers `f`
   */
  private[zubr] def hides(rules: Option[Rules], f: File): Boolean =
    rules.exists { r =>
      val named     = normalize(f.getAbsolutePath)
      val spellings = List(named, scala.util.Try(f.getCanonicalPath).getOrElse(named)).flatMap(p => List(p, unfirm(p))).distinct
      r.hidden.exists(re => spellings.exists(p => java.util.regex.Pattern.compile(re).matcher(p).find()))
    }

  // ---- one command ----

  /** The argv to spawn for a command, after refusing a setuid/setgid binary and checking that the kernel enforces
   *  profiles.
   *  @param t     the command
   *  @param args  its arguments
   *  @param rules the JVM's rules (None: no sandbox)
   *  @return the argv
   *  @throws SecurityException when the command cannot run sandboxed
   */
  private[zubr] def argv(t: Exec.Target, args: Seq[String], rules: Option[Rules]): List[String] =
    val ok = available
    rules.filter(_ => ok).foreach { r =>
      refuseSetuid(t, r.host)
      ensureEnforced()
    }
    argvFor(t, args, rules, ok)

  /** The argv for a command: itself, or under sandbox-exec with the JVM's rules plus those derived from what it
   *  requires.
   *  @param t         the command
   *  @param args      its arguments
   *  @param rules     the JVM's rules (None: no sandbox)
   *  @param available whether sandbox-exec exists here
   *  @return the argv
   *  @throws SecurityException when there are rules but no sandbox (fail closed)
   */
  private[zubr] def argvFor(t: Exec.Target, args: Seq[String], rules: Option[Rules], available: Boolean): List[String] =
    rules match
      case None => t.path :: args.toList
      case Some(r) if !available && r.host =>
        throw SecurityException(
          "zubr: this host restricts which paths commands may touch, which needs an OS sandbox (macOS sandbox-exec); " +
            "none is available here, so commands are refused")
      case Some(_) if !available =>
        throw SecurityException(
          "zubr: commands run under an OS sandbox by default (macOS sandbox-exec), and none is available here, so " +
            "they are refused. To run them without one, call zubr.Sandbox.off() before the first command " +
            "(zubr run --no-sandbox).")
      case Some(r) =>
        val (profile, params) = forCommand(r, t)
        (Exe :: params.flatMap((k, v) => List("-D", s"$k=$v"))) ++ List("-p", profile, t.path) ++ args

  /** The profile for one command and its params: the JVM's rules plus a rule for each of Unrestricted (exec only its
   *  own binaries), NetAccess, FileWrite and ProcessControl it lacks. In Seatbelt a rule with a filter beats one
   *  without, whatever their order, so the profile adds no filtered allow that would undo an unfiltered deny.
   *  @param r the JVM's rules
   *  @param t the command
   *  @return the profile text and its params
   */
  private[zubr] def forCommand(r: Rules, t: Exec.Target): (String, List[(String, String)]) =
    val all = t.perms("Unrestricted")
    def lacks(p: String) = !all && !t.perms(p)
    // every spelling the kernel may check an exec against: as named, resolved, without the firmlink prefix
    val execs =
      if all || !t.execLimited then Nil
      else (t.path :: t.spawns).flatMap(p => List(p, realOrSame(p))).flatMap(p => List(p, kernelPath(p))).distinct
    val execParams = execs.zipWithIndex.map((p, i) => s"ZUBR_EXEC$i" -> p)
    val execRules =
      if execParams.isEmpty then Nil
      else List("(deny process-exec*)",
        s"(allow process-exec ${execParams.map((k, _) => s"""(literal (param "$k"))""").mkString(" ")})")
    val sockets = if r.host && !all && !lacks("NetAccess") then List(noUnixSockets) else Nil
    val late = (if lacks("NetAccess") then List(noNetwork) else Nil) ++
      (if lacks("FileWrite") then List(noWrites) else Nil) ++
      (if lacks("ProcessControl") then noSignals else Nil)
    val text = (List("(version 1)", "(allow default)") ++ execRules ++ List(r.profile).filter(_.nonEmpty) ++ sockets ++ late)
      .mkString("\n")
    (text, r.params ++ execParams)

  /** @param p a path
   *  @return its real path (what the kernel checks an exec against), or `p` if it cannot be resolved
   */
  private def realOrSame(p: String): String = scala.util.Try(Path.of(p).toRealPath().toString).getOrElse(p)

  private final val DataVolume = "/System/Volumes/Data" // a constant: inlined, so no initialisation order applies

  /** @param p a path
   *  @return `p` without the `/System/Volumes/Data` prefix: the spelling Seatbelt matches for a firmlinked path
   */
  private[zubr] def unfirm(p: String): String = if p.startsWith(DataVolume + "/") then p.drop(DataVolume.length) else p

  /** @param p an absolute path
   *  @return its [[unfirm]] spelling if that is the same file, else `p`; callers add it next to `p`, never instead
   */
  private[zubr] def kernelPath(p: String): String =
    val short = unfirm(p)
    if short != p && scala.util.Try(Files.isSameFile(Path.of(short), Path.of(p))).getOrElse(false) then short else p

  /** Refuses a setuid/setgid command or helper up front: macOS does not start one under a sandbox (exit 71).
   *  @param t    the command
   *  @param host whether the host installed the rules (then there is no opt-out)
   *  @throws SecurityException for a setuid or setgid binary
   */
  private[zubr] def refuseSetuid(t: Exec.Target, host: Boolean): Unit =
    def sugid(p: String) =
      (scala.util.Try(Files.getAttribute(Path.of(p), "unix:mode").asInstanceOf[Int]).getOrElse(0) & 0xC00) != 0
    (t.path :: t.spawns).find(sugid).foreach { p =>
      val way =
        if host then "this host runs every command in one, so it cannot run here"
        else "to run it, turn the sandbox off (zubr run --no-sandbox, or Sandbox.off() before the first command)"
      throw SecurityException(s"zubr: $p is setuid/setgid, and macOS does not start such programs in a sandbox; $way. " +
        "Some have unprivileged alternatives (pgrep instead of ps).")
    }

  /** Outcome of [[selfTest]]. */
  private[zubr] enum Probe:
    case Enforced
    case NotEnforced(why: String)
    case NotRun(why: String)

  private val probe     = AtomicReference[Option[Probe]](None)
  private val probeLock = new Object

  /** Runs [[selfTest]] before the first sandboxed command; keeps a definite verdict for the JVM and retries a probe
   *  that could not run.
   *  @param exe the sandbox-exec to check (tests pass a stand-in)
   *  @throws SecurityException unless the sandbox enforced the probe's rules
   */
  private[zubr] def ensureEnforced(exe: String = Exe): Unit =
    val verdict = probeLock.synchronized {
      probe.get.getOrElse {
        val v = selfTest(exe)
        v match
          case Probe.NotRun(_) => ()
          case _               => probe.set(Some(v))
        v
      }
    }
    verdict match
      case Probe.Enforced => ()
      case Probe.NotEnforced(why) =>
        throw SecurityException(s"zubr: the OS sandbox did not enforce a test rule ($why), so commands are refused: " +
          "they would run without the limits their permissions promise")
      case Probe.NotRun(why) =>
        throw SecurityException(s"zubr: could not check that the OS sandbox enforces its rules ($why), so this " +
          "command is refused")

  /** Tests only: sets (or clears) the remembered self-test verdict.
   *  @param v the verdict to remember
   */
  private[zubr] def setProbeForTests(v: Option[Probe]): Unit = probeLock.synchronized { probe.set(v) }

  /** Tests only.
   *  @return the remembered self-test verdict
   */
  private[zubr] def probeForTests: Option[Probe] = probe.get

  /** Checks that sandbox-exec enforces a profile: a denied write and a denied exec, each with a positive control.
   *  @param exe  the sandbox-exec to check
   *  @param base where the probe's directory goes
   *  @return the verdict
   */
  private[zubr] def selfTest(exe: String, base: Path = Path.of(sys.props("java.io.tmpdir"))): Probe =
    val profile =
      """(version 1)(allow default)(deny file-write* (literal (param "ZUBR_DENIED")) (literal (param "ZUBR_DENIED_SHORT")))(deny process-exec* (literal "/usr/bin/false"))"""
    val script = """/usr/bin/touch "$1" "$2" 2>/dev/null; /usr/bin/false 2>/dev/null; echo "false=$?""""
    try
      val d       = Files.createTempDirectory(base, "zubr-selftest").toRealPath()
      val allowed = d.resolve("allowed")
      val denied  = d.resolve("denied")
      try
        // both spellings of the denied path: Seatbelt may match either
        val r = Exec.spawn(exe, List("-D", s"ZUBR_DENIED=$denied", "-D", s"ZUBR_DENIED_SHORT=${unfirm(denied.toString)}",
          "-p", profile, "/bin/sh", "-c", script, "sh", allowed.toString, denied.toString), timeoutMs = 10_000,
          maxOutputBytes = 64 * 1024)
        val out = r.stdout.trim
        if !Files.exists(allowed) || !out.startsWith("false=") then
          Probe.NotRun(s"exit ${r.exitCode}: ${(out + " " + r.stderr.trim).trim.take(200)}")
        else if Files.exists(denied) then Probe.NotEnforced("a denied write succeeded")
        else if out == "false=1" then Probe.NotEnforced("a denied exec succeeded")
        else Probe.Enforced
      finally
        Files.deleteIfExists(allowed); Files.deleteIfExists(denied); Files.deleteIfExists(d)
    catch case e: (java.io.IOException | RuntimeException) => Probe.NotRun(String.valueOf(e.getMessage))

  /** Appends [[hint]] to a failed command's stderr when the library default probably refused it (an EPERM message
   *  naming a path).
   *  @param r     the command's result
   *  @param rules the rules it ran under
   *  @return `r`, with the hint when it applies
   */
  private[zubr] def withHint(r: Result, rules: Option[Rules]): Result = rules match
    case Some(rl) if !rl.host && !r.ok && r.stderr.linesIterator.exists(l => l.contains("Operation not permitted") && l.contains('/')) =>
      val sep = if r.stderr.isEmpty || r.stderr.endsWith("\n") then "" else "\n"
      r.copy(stderr = r.stderr + sep + hint + "\n")
    case _ => r

  private[zubr] val hint: String =
    "zubr: probably refused by the default sandbox (commands write only in the working directory and temp dirs, " +
      "never touch secrets such as .ssh, a command without FileWrite writes nothing but its output, and one without " +
      "Unrestricted starts no program but its own helpers). To allow a directory: zubr run --allow-write DIR, or " +
      "Sandbox.allowWrite(DIR) before the first command; to read a secret: --allow-read NAME, or " +
      "Sandbox.allowRead(NAME); to run without the sandbox: --no-sandbox, or Sandbox.off()."

  // ---- patterns ----

  /** The regex a slash-free name pattern becomes (tests). */
  private[zubr] def toRegexForTests(name: String): String = "/" + toRegex(name) + "(/|$)"

  /** The regex an absolute pattern becomes, as given (tests). */
  private[zubr] def absRegexForTests(path: String): String = "^" + toRegex(path) + "(/|$)"

  /** `//x` is `/x` (and `//` the root), as for the file system. */
  private def normalize(p: String): String = p.replaceAll("/{2,}", "/")

  private def validate(p: String): Unit =
    val q = p.stripSuffix("/")
    require(q.nonEmpty, s"zubr: path pattern '$p' is empty or the root")
    require(q.startsWith("/") || !q.contains('/'), s"zubr: path pattern '$p' must be absolute or a single name (no '/')")

  /** The forms of a writable root the profile names (as given, resolved, and their [[kernelPath]]), after checking it
   *  can be one. They reach sandbox-exec as `-D` values, so quotes and backslashes are fine.
   *  @param r a writable root
   *  @return its distinct forms
   *  @throws IllegalArgumentException if it is relative, missing, the root, or has control characters
   */
  private[zubr] def writableVariants(r: String): List[String] =
    require(r.startsWith("/"), s"zubr: writable root '$r' must be absolute")
    val f = File(r)
    require(f.isDirectory, s"zubr: writable root '$r' is not an existing directory")
    val variants = List(normalize(r).stripSuffix("/"), f.getCanonicalPath).flatMap(v => List(v, kernelPath(v))).distinct
    // The root would make everything writable (and "" is no path): never an allowed root.
    require(!variants.exists(v => v.isEmpty || v == "/"), s"zubr: writable root '$r' would allow writing anywhere")
    for v <- variants do require(!v.exists(_.isControl), s"zubr: writable root '$v' has control characters")
    variants

  private def isGlob(c: Char) = "*?[{".contains(c)

  /** Absolute: the path (given and resolved) or anything below it, plus a name rule for a glob before the last
   *  component. Name: any component (paths are absolute).
   */
  private def regexes(p: String): Seq[String] =
    val q = p.stripSuffix("/")
    if !q.startsWith("/") then List("/" + toRegex(q) + "(/|$)")
    else
      val positional = variants(q).map(v => "^" + toRegex(v) + "(/|$)")
      val parts      = q.split('/').toList.drop(1)
      val globAt     = parts.indexWhere(_.exists(isGlob))
      val byName =
        if globAt < 0 || globAt == parts.length - 1 && !parts.last.contains("**") then Nil
        else if parts.last == "*" || parts.last.contains("**") then
          variants("/" + parts.take(globAt).mkString("/")).map(v => "^" + toRegex(v) + "(/|$)")
        else List("/" + toRegex(parts.last) + "(/|$)")
      positional ++ byName

  /** The pattern as given and with its non-glob prefix resolved through symlinks, each also without the firmlink
   *  prefix. Only used to deny, so an extra spelling only denies more.
   */
  private def variants(q: String): Seq[String] =
    val parts  = q.split('/').toList.drop(1)
    val prefix = parts.takeWhile(!_.exists(isGlob))
    val rest   = parts.drop(prefix.length)
    val named  = "/" + prefix.mkString("/")
    val real   = scala.util.Try(File(named).getCanonicalPath).getOrElse(named)
    List(named, real).flatMap(b => List(b, unfirm(b))).distinct.map(base => (base :: rest).mkString("/").replaceAll("//+", "/"))

  private def ancestorRegexes(p: String): Seq[String] =
    variants(p.stripSuffix("/")).flatMap { v =>
      val prefix = v.split('/').toList.drop(1).takeWhile(!_.exists(isGlob))
      prefix.inits.toList.drop(1).filter(_.nonEmpty).map(a => "^" + toRegex("/" + a.mkString("/")) + "$")
    }

  private def toRegex(glob: String): String =
    val b = StringBuilder()
    var i = 0
    while i < glob.length do
      glob(i) match
        case '*' if glob.startsWith("**", i) => b ++= ".*"; i += 1
        case '*'                             => b ++= "[^/]*"
        case '?'                             => b ++= "[^/]"
        case '[' =>
          // A class may start with `!`/`^` and then `]` as a member (`[]a]`), so the closing `]` comes later.
          var j = i + 1
          if j < glob.length && (glob(j) == '!' || glob(j) == '^') then j += 1
          if j < glob.length && glob(j) == ']' then j += 1
          val end = glob.indexOf(']', j); b ++= "[^/]"; if end > 0 then i = end
        case '{' =>
          val end = glob.indexOf('}', i + 1); b ++= "[^/]*"; if end > 0 then i = end
        case c if c.isLetter && c < 128     => b ++= s"[${c.toLower}${c.toUpper}]"
        case c if c.isDigit || c == '/' || c == '_' || c == '-' => b += c
        case c if c == '"' || c == '\\' || c.isControl => b += '.'
        case c if ".^$|()+]}".contains(c)  => b += '\\'; b += c
        case c                              => b += c
      i += 1
    b.toString
