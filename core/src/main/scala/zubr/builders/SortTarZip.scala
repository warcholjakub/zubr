package zubr.builders

import zubr.*
import scala.annotation.implicitNotFound

/** Shared rules for the typed builders. */
private[zubr] object Positional:
  /** Values that the tool would parse as an option (`-x`, `--foo=…`, `-` for stdin/stdout) or, for bsdtar,
   *  as an archive include (`@file`) are rejected; a path that really starts like that can be written `./…`.
   */
  def check(tool: String, what: String, v: String, at: Boolean = false, plus: Boolean = false): String =
    require(v.nonEmpty, s"$tool: $what must not be empty")
    require(!v.startsWith("-"), s"$tool: $what '$v' would be read as an option; for a path, write './$v'")
    require(!(at && v.startsWith("@")), s"$tool: $what '$v' would be read as an archive include; for a path, write './$v'")
    require(!(plus && v.startsWith("+")), s"$tool: $what '$v' would be read as an obsolete +POS key; for a path, write './$v'")
    v

  def hint(tool: String, reqs: String) =
    s"Scripts: Caps.grant[$reqs] { ... }. Agents: Agent.requestPermissions[$reqs](\"why\") { ... }"

/** Typed `sort` (needs FileWrite for temporary files). Never emits `--compress-program`, which runs
 *  an arbitrary program; that is only reachable through `cmd.sort.raw(...)` (Unrestricted).
 */
final class SortQuery private (bin: String, files: Vector[String], flags: Vector[String], out: Option[String],
    keys: Vector[String], sep: Option[Char]):
  /** @return sort's arguments: flags, `-t`, the `-k` keys in order, `-o`, then the files */
  private[zubr] def argv: Vector[String] =
    flags ++ sep.toVector.flatMap(c => Vector("-t", c.toString)) ++ keys.flatMap(k => Vector("-k", k)) ++
      out.toVector.flatMap(o => Vector("-o", o)) ++ files

  /** @param f a flag without an operand
   *  @return this query with `f` (once)
   */
  private def flag(f: String) = new SortQuery(bin, files, if flags.contains(f) then flags else flags :+ f, out, keys, sep)

  def numeric: SortQuery = flag("-n")
  def reverse: SortQuery = flag("-r")
  def unique: SortQuery  = flag("-u")

  /** `-o`: write the result to `file` instead of stdout (sort may name one of its inputs).
   *  @param file the output file
   *  @return this query, writing there
   *  @throws IllegalArgumentException for a name sort would read as an option
   */
  def output(file: String): SortQuery =
    new SortQuery(bin, files, flags, Some(Positional.check("sort", "output file", file)), keys, sep)

  /** `-k`: sort by a key (repeatable; later keys break ties), `FIELD[.CHAR][OPTS][,FIELD[.CHAR][OPTS]]`: `"2"` from
   *  field 2 to the end of the line, `"2,2n"` field 2 alone, as a number.
   *  @param spec the key
   *  @return this query, sorting by it too
   *  @throws IllegalArgumentException for a key /usr/bin/sort would refuse (a field of 0, two sort methods, ...)
   */
  def key(spec: String): SortQuery =
    require(SortQuery.KeySpec.matches(spec),
      s"sort: key '$spec' is not FIELD[.CHAR][OPTS][,FIELD[.CHAR][OPTS]] (e.g. 2, 2,2n, 1.3,1.5)")
    require(SortQuery.Number.findAllIn(spec).forall(n => BigInt(n) <= SortQuery.MaxNumber),
      s"sort: key '$spec' has a number above ${SortQuery.MaxNumber}")
    val methods = spec.filter(SortQuery.Methods).distinct
    require(methods.length <= 1, s"sort: key '$spec' combines the sort methods ${methods.mkString(" ")}; sort takes one per key")
    new SortQuery(bin, files, flags, out, keys :+ spec, sep)

  /** `-t`: fields are separated by `c` (default: runs of blanks); the last call wins.
   *  @param c an ASCII character other than NUL (commands run in the C locale)
   *  @return this query, splitting fields at `c`
   *  @throws IllegalArgumentException for NUL or a non-ASCII character
   */
  def separator(c: Char): SortQuery =
    require(c != '\u0000' && c < '\u0080', f"sort: the separator must be an ASCII character other than NUL, not U+${c.toInt}%04X")
    new SortQuery(bin, files, flags, out, keys, Some(c))

  /** Runs sort.
   *  @param r evidence for FileRead
   *  @param w evidence for FileWrite
   *  @param o timeout, stdin (sort reads it when no files are given), directory
   *  @return sort's result
   */
  def run()(using
      @implicitNotFound("cmd.sort(...).run() requires FileRead & FileWrite (FileRead missing). Scripts: Caps.grant[FileRead & FileWrite] { ... }. Agents: Agent.requestPermissions[FileRead & FileWrite](\"why\") { ... }") r: Has[FileRead],
      @implicitNotFound("cmd.sort(...).run() requires FileRead & FileWrite (FileWrite missing). Scripts: Caps.grant[FileRead & FileWrite] { ... }. Agents: Agent.requestPermissions[FileRead & FileWrite](\"why\") { ... }") w: Has[FileWrite],
      o: ExecOptions = ExecOptions.Default
  ): Result = Exec.run(Exec.target(bin, "FileRead", "FileWrite"), argv, o, r, "FileRead", w, "FileWrite")

object SortQuery:
  /** A field or start character number: from 1, leading zeros allowed (as /usr/bin/sort reads it). */
  private val Pos = "0*[1-9][0-9]*"

  /** `-k`'s operand: one or two positions; an end character may be 0. */
  private val KeySpec = s"$Pos(\\.$Pos)?[bdfghiMnRrV]*(,$Pos(\\.[0-9]+)?[bdfghiMnRrV]*)?".r

  /** A number in a key. */
  private val Number = "[0-9]+".r

  /** The largest number sort reads in a key (an `unsigned long`). */
  private val MaxNumber: BigInt = BigInt(2).pow(64) - 1

  /** Sort methods: at most one per key. */
  private val Methods: Set[Char] = Set('g', 'h', 'M', 'n', 'R', 'V')

  private[zubr] def start(bin: String, files: Seq[String]): SortQuery =
    new SortQuery(bin, files.toVector.map(Positional.check("sort", "file", _, plus = true)), Vector.empty, None,
      Vector.empty, None)

/** Typed bsdtar (macOS `/usr/bin/tar`): compression runs in-process (libarchive); options that spawn a program
 *  (`-I`, `--use-compress-program`, ...) and `-P` are never emitted, and the sandbox lets tar exec nothing but itself.
 */
sealed abstract class TarArgs[Self] private[builders] (mode: String, archive: String, rest: Vector[String], comp: Option[String]):
  private[zubr] def argv: Vector[String] = Vector(mode) ++ comp.toVector ++ Vector("-f", archive) ++ rest
  protected def withComp(c: String): Self
  def gzip: Self  = withComp("-z")
  def bzip2: Self = withComp("-j")
  def xz: Self    = withComp("-J")

/** `cmd.tar.list(archive)`: reads only. */
final class TarList private[builders] (bin: String, archive: String, comp: Option[String])
    extends TarArgs[TarList]("-t", archive, Vector.empty, comp):
  protected def withComp(c: String) = new TarList(bin, archive, Some(c))

  /** Runs tar.
   *  @param r evidence for FileRead
   *  @param o timeout, stdin, directory
   *  @return tar's result
   */
  def run()(using
      @implicitNotFound("cmd.tar.list(...).run() requires FileRead. Scripts: Caps.grant[FileRead] { ... }. Agents: Agent.requestPermissions[FileRead](\"why\") { ... }") r: Has[FileRead],
      o: ExecOptions = ExecOptions.Default
  ): Result = Exec.run(Exec.target(bin, "FileRead"), argv, o, r, "FileRead")

/** `cmd.tar.create(...)` / `cmd.tar.extract(...)`: read and write. */
final class TarWrite private[builders] (bin: String, mode: String, archive: String, rest: Vector[String], comp: Option[String])
    extends TarArgs[TarWrite](mode, archive, rest, comp):
  protected def withComp(c: String) = new TarWrite(bin, mode, archive, rest, Some(c))

  /** Runs tar.
   *  @param r evidence for FileRead
   *  @param w evidence for FileWrite
   *  @param o timeout, stdin, directory
   *  @return tar's result
   */
  def run()(using
      @implicitNotFound("cmd.tar.create/extract(...).run() requires FileRead & FileWrite (FileRead missing). Scripts: Caps.grant[FileRead & FileWrite] { ... }. Agents: Agent.requestPermissions[FileRead & FileWrite](\"why\") { ... }") r: Has[FileRead],
      @implicitNotFound("cmd.tar.create/extract(...).run() requires FileRead & FileWrite (FileWrite missing). Scripts: Caps.grant[FileRead & FileWrite] { ... }. Agents: Agent.requestPermissions[FileRead & FileWrite](\"why\") { ... }") w: Has[FileWrite],
      o: ExecOptions = ExecOptions.Default
  ): Result = Exec.run(Exec.target(bin, "FileRead", "FileWrite"), argv, o, r, "FileRead", w, "FileWrite")

object TarQuery:
  private def a(v: String, what: String) = Positional.check("tar", what, v, at = true)
  private[zubr] def list(bin: String, archive: String): TarList = new TarList(bin, a(archive, "archive"), None)
  private[zubr] def create(bin: String, archive: String, files: Seq[String]): TarWrite =
    new TarWrite(bin, "-c", a(archive, "archive"), files.toVector.map(a(_, "file")), None)
  private[zubr] def extract(bin: String, archive: String, into: String): TarWrite =
    new TarWrite(bin, "-x", a(archive, "archive"), Vector("-C", a(into, "target directory")), None)

/** Typed Info-ZIP `zip`. Never emits `-T`/`-TT`/`--unzip-command` (they run unzip or a given program; verified:
 *  `zip -T` fails to "spawn unzip" under a sandbox) nor `-@`. ZIPOPT/ZIP env vars are scrubbed by Exec.
 */
final class ZipQuery private (bin: String, archive: String, files: Vector[String], flags: Vector[String]):
  private[zubr] def argv: Vector[String] = flags ++ Vector(archive) ++ files
  private def flag(f: String) = new ZipQuery(bin, archive, files, if flags.contains(f) then flags else flags :+ f)

  def recursive: ZipQuery = flag("-r")
  def quiet: ZipQuery     = flag("-q")

  /** Runs zip.
   *  @param r evidence for FileRead
   *  @param w evidence for FileWrite
   *  @param o timeout, stdin, directory
   *  @return zip's result
   */
  def run()(using
      @implicitNotFound("cmd.zip(...).run() requires FileRead & FileWrite (FileRead missing). Scripts: Caps.grant[FileRead & FileWrite] { ... }. Agents: Agent.requestPermissions[FileRead & FileWrite](\"why\") { ... }") r: Has[FileRead],
      @implicitNotFound("cmd.zip(...).run() requires FileRead & FileWrite (FileWrite missing). Scripts: Caps.grant[FileRead & FileWrite] { ... }. Agents: Agent.requestPermissions[FileRead & FileWrite](\"why\") { ... }") w: Has[FileWrite],
      o: ExecOptions = ExecOptions.Default
  ): Result = Exec.run(Exec.target(bin, "FileRead", "FileWrite"), argv, o, r, "FileRead", w, "FileWrite")

object ZipQuery:
  private[zubr] def start(bin: String, archive: String, files: Seq[String]): ZipQuery =
    new ZipQuery(bin, Positional.check("zip", "archive", archive), files.toVector.map(Positional.check("zip", "file", _)), Vector.empty)
