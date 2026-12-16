package zubr.gen

import java.io.{File, IOException}
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path}
import java.util.concurrent.TimeUnit

/** Finds what actually runs for a PATH entry:
 *  realpath → `/bin/sh` trampoline → thin shell wrapper → xcrun shim, repeated until a fixed point.
 *  Anything that can't be followed becomes `ExeKind.Unresolved` (⇒ Unrestricted later; fail closed).
 *
 *  @param xcrunFind   `xcrun --find <name>`; injectable for tests
 *  @param trampolines realpath of a trampoline → the selector symlink it follows
 */
final class Resolver(
    xcrunFind: String => Either[String, String] = Resolver.xcrunFind,
    trampolines: Map[String, String] = Map("/bin/sh" -> "/private/var/select/sh"),
    maxHops: Int = 8
):
  def resolve(name: String, invoked: String): Exe =
    // `execPath` is the path exec'd at this step; xcrun shims look up basename(argv[0]) = its basename.
    def loop(execPath: String, via: Vector[Hop], seen: Set[String]): Exe =
      def done(at: String, kind: ExeKind, hops: Vector[Hop]) = Exe(name, invoked, at, kind, hops.toList)
      def unresolved(why: String)                           = done(execPath, ExeKind.Unresolved(why), via)
      if via.size > maxHops then unresolved(s"more than $maxHops resolution hops")
      else
        Resolver.realpath(execPath) match
          case Left(err) => unresolved(err)
          case Right(real) if seen(real) => unresolved(s"resolution loop at $real")
          case Right(real) =>
            val hops  = if real != Path.of(execPath).toAbsolutePath.normalize.toString then via :+ Hop.Symlink(real) else via
            val seen1 = seen + real
            trampolines.get(real) match
              case Some(selector) =>
                Resolver.realpath(selector) match
                  case Left(err) => done(real, ExeKind.Unresolved(s"trampoline $real: selector $selector: $err"), hops)
                  case Right(t)  => loop(t, hops :+ Hop.ShTrampoline(t), seen1)
              case None =>
                FileKind.detect(Path.of(real)) match
                  case s: ExeKind.Script =>
                    FileKind.wrapperTarget(Path.of(real)) match
                      case Some(t) => loop(t, hops :+ Hop.ShellWrapper(t), seen1)
                      case None    => done(real, s, hops)
                  case ExeKind.MachO =>
                    MachO.linkedDylibs(Path.of(real)) match
                      case Left(err) => done(real, ExeKind.Unresolved(s"malformed Mach-O: $err"), hops)
                      case Right(libs) if libs(MachO.XcselectDylib) =>
                        val tool = Path.of(execPath).getFileName.toString
                        val answer =
                          if tool.startsWith("-") || tool.exists(_.isControl) then Left("name is not a tool name")
                          else xcrunFind(tool)
                        answer match
                          case Left(err) =>
                            done(real, ExeKind.Unresolved(s"xcrun shim: xcrun --find $tool failed: $err"), hops)
                          case Right(t) if Resolver.realpath(t) == Right(real) =>
                            // e.g. leaks, heap, atos, xcode-select, CLT m4/yacc: not a shim, but may run developer
                            // tools chosen by xcode-select — can't tell what runs ⇒ fail closed.
                            done(real, ExeKind.Unresolved(
                              s"links libxcselect (may run tools chosen by xcode-select); xcrun --find $tool points back at itself"), hops)
                          case Right(t) => loop(t, hops :+ Hop.XcrunShim(t), seen1)
                      case Right(_) => done(real, ExeKind.MachO, hops)
                  case other => done(real, other, hops)
    loop(invoked, Vector.empty, Set.empty)

object Resolver:
  private[gen] def realpath(p: String): Either[String, String] =
    try Right(Path.of(p).toRealPath().toString)
    catch case e: IOException => Left(s"cannot resolve $p: $e")

  /** `/usr/bin/xcrun --find <tool>` in the same scrubbed environment zubr runs commands in (PATH=/usr/bin:/bin),
   *  so it answers for the developer dir the shim will use at runtime. `--find` does not run the tool.
   */
  def xcrunFind(tool: String): Either[String, String] =
    val pb = ProcessBuilder("/usr/bin/xcrun", "--find", tool)
    pb.environment().clear()
    pb.environment().put("PATH", "/usr/bin:/bin")
    pb.redirectInput(ProcessBuilder.Redirect.from(File("/dev/null")))
    val out = TempFile.fresh("zubr-xcrun", ".out")
    val err = TempFile.fresh("zubr-xcrun", ".err")
    try
      pb.redirectOutput(out.toFile).redirectError(err.toFile)
      val p = pb.start()
      try
        if !p.waitFor(30, TimeUnit.SECONDS) then Left("timed out")
        else
          val o = Files.readString(out, UTF_8).trim
          if p.exitValue() == 0 && o.startsWith("/") && !o.contains('\n') then Right(o)
          else Left(Option(Files.readString(err, UTF_8).trim).filter(_.nonEmpty).getOrElse(s"exit ${p.exitValue()}"))
      finally if p.isAlive then p.destroyForcibly()
    catch case e: IOException => Left(e.toString)
    finally
      Files.deleteIfExists(out)
      Files.deleteIfExists(err)
