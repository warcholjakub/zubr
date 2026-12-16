package zubr.builders

import zubr.*
import scala.annotation.implicitNotFound

/** Typed `find`: each step demands exactly the permission it adds (`run()` FileRead, `.delete` FileWrite, `.exec(c)`
 *  whatever `c` needs); arbitrary flags only through `cmd.find.raw(...)` (Unrestricted). Predicates are emitted
 *  before actions whatever the call order, as `-delete -name x` would delete everything.
 */
final class FindQuery private (t: Exec.Target, root: String, preds: Vector[String], actions: Vector[String], chk: () => Unit):
  /** The argument vector passed to find (without the binary). */
  private[zubr] def argv: Vector[String] = (root +: preds) ++ actions

  /** find as the sandbox sees it (tests).
   *  @return find's own permissions plus those of every `.exec` command
   */
  private[zubr] def target: Exec.Target = t

  /** @param p a predicate and its operands
   *  @return this query with `p` added
   */
  private def pred(p: String*): FindQuery^{this} = new FindQuery(t, root, preds ++ p, actions, chk)

  /** `-name`: the pattern is matched against the file name alone.
   *  @param glob a pattern for the file name
   *  @return this query, matching only such names
   */
  def name(glob: String): FindQuery^{this} = new FindQuery(t, root, preds ++ Vector("-name", glob), actions, chk)

  /** `-iname`: like [[name]], ignoring case.
   *  @param glob a pattern for the file name
   *  @return this query, matching only such names
   */
  def iname(glob: String): FindQuery^{this} = pred("-iname", glob)

  /** `-path`: the pattern is matched against the whole path find prints (root included; `*` matches `/` too).
   *  @param glob a pattern for the path
   *  @return this query, matching only such paths
   */
  def path(glob: String): FindQuery^{this} = pred("-path", glob)

  /** @return this query, matching only regular files (`-type f`) */
  def files: FindQuery^{this} = pred("-type", "f")

  /** @return this query, matching only directories (`-type d`) */
  def dirs: FindQuery^{this} = pred("-type", "d")

  /** @return this query, matching only symbolic links (`-type l`) */
  def links: FindQuery^{this} = pred("-type", "l")

  /** `-maxdepth`: descend at most `n` levels below the root (0: the root itself only).
   *  @param n levels, >= 0
   *  @return this query, limited so
   *  @throws IllegalArgumentException for a negative `n`
   */
  def maxDepth(n: Int): FindQuery^{this} =
    require(n >= 0, s"find: maxDepth must be >= 0, not $n")
    pred("-maxdepth", n.toString)

  /** `-mindepth`: match nothing less than `n` levels below the root (1: everything but the root).
   *  @param n levels, >= 0
   *  @return this query, limited so
   *  @throws IllegalArgumentException for a negative `n`
   */
  def minDepth(n: Int): FindQuery^{this} =
    require(n >= 0, s"find: minDepth must be >= 0, not $n")
    pred("-mindepth", n.toString)

  /** `-mtime`, in find's own notation: `"-7"` modified less than 7 days ago, `"+30"` more than 30 days ago, `"2"`
   *  exactly 2 (rounded up); with units (`s m h d w`, combinable) exact: `"-90m"`, `"+1h30m"`.
   *  @param spec `[+-]N` or `[+-]` followed by one or more `N<unit>`
   *  @return this query, matching only files modified so
   *  @throws IllegalArgumentException for any other spec
   */
  def mtime(spec: String): FindQuery^{this} =
    require(FindQuery.MtimeSpec.matches(spec), s"find: mtime '$spec' is not [+-]N or [+-]N<s|m|h|d|w>... (e.g. -7, +1h30m)")
    pred("-mtime", spec)

  def delete(using
      @implicitNotFound("cmd.find(...).delete requires FileWrite. Scripts: Caps.grant[FileWrite] { ... }. Agents: Agent.requestPermissions[FileWrite](\"why\") { ... }") w: Has[FileWrite]
  ): FindQuery^{this, w} =
    new FindQuery(t.requiring("FileWrite"), root, preds, actions :+ "-delete", () => { chk(); w.check("FileWrite") })

  /** `-exec c args {} ;` per file, as a test: later steps (`.delete`) act only on files `c` succeeded on, and find
   *  exits 1 if `c` failed on any. Requires whatever `c` requires. An argument containing `{}` takes the file's place
   *  (`.exec(cmd.cp, "{}", "backup/")`); one that would end `-exec` early is refused.
   *  @param c    the command to run on each file
   *  @param args its arguments
   *  @return this query, running `c` on each match
   *  @throws IllegalArgumentException for an argument that would end `-exec`
   */
  def exec(c: Command, args: String*)(using r: CanRun[c.type]^): FindQuery^{this, r} =
    FindQuery.endsExec(args).foreach(a =>
      throw IllegalArgumentException(s"find: an -exec argument '$a' would end -exec early; it cannot be passed"))
    val call = if args.exists(_.contains("{}")) then args.toVector else args.toVector :+ "{}"
    // failed files also go to `false {} +`, so find exits 1; never `c {} +`: always true, it runs at the end
    new FindQuery(t.running(r.target, FindQuery.False), root, preds,
      actions ++ (Vector("(", "-exec", r.target.path) ++ call ++
        Vector(";", "-o", "(", "-exec", FindQuery.False, "{}", "+", "-false", ")", ")")),
      () => { chk(); r.check() })

  /** Runs find.
   *  @param p evidence for FileRead
   *  @param o timeout, stdin, directory
   *  @return find's result
   */
  def run()(using
      @implicitNotFound("cmd.find(...).run() requires FileRead. Scripts: Caps.grant[FileRead] { ... }. Agents: Agent.requestPermissions[FileRead](\"why\") { ... }") p: Has[FileRead],
      o: ExecOptions = ExecOptions.Default
  ): Result =
    chk(); p.check("FileRead"); Exec.run(t, argv, o)

object FindQuery:
  /** What `.exec` sends the files its command failed on (see [[FindQuery.exec]]). */
  private val False = "/usr/bin/false"

  /** find's `-mtime` operand: days, or a combination of units. */
  private val MtimeSpec = "[+-]?([0-9]+|([0-9]+[smhdw])+)".r

  /** The first argument at which find would end `-exec`: one starting with `;`, or with `+` right after `{}`.
   *  @param args the command's arguments
   *  @return that argument, if any
   */
  private def endsExec(args: Seq[String]): Option[String] =
    ("" +: args).zip(args).collectFirst { case (prev, a) if a.startsWith(";") || prev == "{}" && a.startsWith("+") => a }

  /** Entry point for generated code: `cmd.find(root)`. A root starting with '-', or one of find's operators
   *  `!`, `(`, `)`, would be parsed as part of the expression instead of as a path.
   */
  private[zubr] def start(bin: String, root: String): FindQuery =
    require(!root.startsWith("-"), "find root must not start with '-'")
    require(!Set("!", "(", ")").contains(root), s"find root '$root' is a find operator; to mean a path, write './$root'")
    new FindQuery(Exec.target(bin, "FileRead"), root, Vector.empty, Vector.empty, () => ())
