// Test fixture: the shape of generated code for a few commands, compiled WITH capture checking
// as a separate file in package zubr. Binary paths are fixed to this Mac's /bin and /usr/bin.
package zubr

import scala.annotation.implicitNotFound
import zubr.builders.{FindQuery, SortQuery, TarList, TarQuery, TarWrite, ZipQuery}

@caps.assumeSafe
object cmd:
  object rm extends Command:
    private def target = Exec.target("/bin/rm", "FileWrite")
    def apply(args: String*)(using
        @implicitNotFound("cmd.rm requires FileWrite. Wrap the call: Caps.grant[FileWrite] { ... }") p1: Has[FileWrite],
        o: ExecOptions = ExecOptions.Default
    ): Result = Exec.run(target, args, o, p1, "FileWrite")
    given canRun(using p1: Has[FileWrite]): (CanRun[rm.type]^{p1}) =
      CanRun.make(target, () => p1.check("FileWrite"))

  object cat extends Command:
    private def target = Exec.target("/bin/cat", "FileRead")
    def apply(args: String*)(using
        @implicitNotFound("cmd.cat requires FileRead.") p1: Has[FileRead],
        o: ExecOptions = ExecOptions.Default
    ): Result = Exec.run(target, args, o, p1, "FileRead")
    given canRun(using p1: Has[FileRead]): (CanRun[cat.type]^{p1}) =
      CanRun.make(target, () => p1.check("FileRead"))

  object echo extends Command:
    private def target = Exec.target("/bin/echo")
    def apply(args: String*)(using o: ExecOptions = ExecOptions.Default): Result = Exec.run(target, args, o)
    given canRun: CanRun[echo.type] = CanRun.make(target, () => ())

  object which extends Command:
    private def target = Exec.target("/usr/bin/which", "FileRead").withoutExecLimit
    def apply(args: String*)(using
        @implicitNotFound("cmd.which requires FileRead.") p1: Has[FileRead],
        o: ExecOptions = ExecOptions.Default
    ): Result = Exec.run(target, args, o, p1, "FileRead")
    given canRun(using p1: Has[FileRead]): (CanRun[which.type]^{p1}) =
      CanRun.make(target, () => p1.check("FileRead"))

  object curl extends Command:
    private def target = Exec.target("/usr/bin/curl", "NetAccess", "FileRead", "FileWrite")
    def apply(args: String*)(using
        @implicitNotFound("cmd.curl requires NetAccess & FileRead & FileWrite (NetAccess missing).") p1: Has[NetAccess],
        @implicitNotFound("cmd.curl requires NetAccess & FileRead & FileWrite (FileRead missing).") p2: Has[FileRead],
        @implicitNotFound("cmd.curl requires NetAccess & FileRead & FileWrite (FileWrite missing).") p3: Has[FileWrite],
        o: ExecOptions = ExecOptions.Default
    ): Result = Exec.run(target, args, o, p1, "NetAccess", p2, "FileRead", p3, "FileWrite")
    given canRun(using p1: Has[NetAccess], p2: Has[FileRead], p3: Has[FileWrite]): (CanRun[curl.type]^{p1, p2, p3}) =
      CanRun.make(target, () => { p1.check("NetAccess"); p2.check("FileRead"); p3.check("FileWrite") })

  object find:
    def apply(root: String): FindQuery = FindQuery.start("/usr/bin/find", root)
    def raw(args: String*)(using
        @implicitNotFound("cmd.find.raw(...) passes raw flags (could be -exec/-delete), so it requires Unrestricted. Prefer the typed builder: cmd.find(root).name(...).run()") p1: Has[Unrestricted],
        o: ExecOptions = ExecOptions.Default
    ): Result = Exec.run(Exec.target("/usr/bin/find", "Unrestricted"), args, o, p1, "Unrestricted")

  object sort:
    def apply(files: String*): SortQuery = SortQuery.start("/usr/bin/sort", files)
    def raw(args: String*)(using
        @implicitNotFound("cmd.sort.raw(...) passes raw flags, so it requires Unrestricted.") p1: Has[Unrestricted],
        o: ExecOptions = ExecOptions.Default
    ): Result = Exec.run(Exec.target("/usr/bin/sort", "Unrestricted"), args, o, p1, "Unrestricted")

  object tar:
    def list(archive: String): TarList = TarQuery.list("/usr/bin/tar", archive)
    def create(archive: String, files: String*): TarWrite = TarQuery.create("/usr/bin/tar", archive, files)
    def extract(archive: String, into: String): TarWrite = TarQuery.extract("/usr/bin/tar", archive, into)
    def raw(args: String*)(using
        @implicitNotFound("cmd.tar.raw(...) passes raw flags, so it requires Unrestricted.") p1: Has[Unrestricted],
        o: ExecOptions = ExecOptions.Default
    ): Result = Exec.run(Exec.target("/usr/bin/tar", "Unrestricted"), args, o, p1, "Unrestricted")

  object zip:
    def apply(archive: String, files: String*): ZipQuery = ZipQuery.start("/usr/bin/zip", archive, files)
    def raw(args: String*)(using
        @implicitNotFound("cmd.zip.raw(...) passes raw flags, so it requires Unrestricted.") p1: Has[Unrestricted],
        o: ExecOptions = ExecOptions.Default
    ): Result = Exec.run(Exec.target("/usr/bin/zip", "Unrestricted"), args, o, p1, "Unrestricted")
