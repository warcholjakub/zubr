package zubr.gen

import Req.*

/** Definitions used by codegen / api-docs tests. */
object Sample:
  def d(name: String, path: String, reqs: Set[Req], origin: Origin, builder: Option[String] = None,
      via: List[Hop] = Nil, resolved: String = "", spawns: List[String] = Nil, probesExec: Boolean = false,
      kind: ExeKind = ExeKind.MachO): Definition =
    Definition(Exe(name, path, if resolved.isEmpty then path else resolved, kind, via), reqs, origin, builder, spawns,
      probesExec)

  private val clt = "/Library/Developer/CommandLineTools/usr/bin/git"

  val golden: List[Definition] = List(
    d("rm", "/bin/rm", Set(FileWrite), Origin.Curated("pledge rpath cpath getpw")),
    d("curl", "/usr/bin/curl", Set(FileRead, FileWrite, NetAccess), Origin.Curated("-o writes, -T reads")),
    d("echo", "/bin/echo", Set(), Origin.Curated("pledge stdio")),
    d("find", "/usr/bin/find", Set(Unrestricted), Origin.Curated("-exec/-ok ⇒ U"), builder = Some("find")),
    d("git", "/usr/bin/git", Set(Unrestricted), Origin.Curated("hooks, aliases"), via = List(Hop.XcrunShim(clt)), resolved = clt),
    d("xz", "/opt/homebrew/bin/xz", Set(FileRead, FileWrite), Origin.Inferred(List("FileWrite: fchmod, fopen, unlink")),
      via = List(Hop.Symlink("/opt/homebrew/Cellar/xz/5.8.1/bin/xz")), resolved = "/opt/homebrew/Cellar/xz/5.8.1/bin/xz"),
    d("jq", "/opt/homebrew/bin/jq", Set(FileRead), Origin.Override(Set(Unrestricted), "/etc/zubr/overrides.json")),
    // what the sandbox needs besides permissions: a fixed helper (diff -l runs pr), no exec limit (which)
    d("diff", "/usr/bin/diff", Set(FileRead), Origin.Curated("`-l` execl /usr/bin/pr"), spawns = List("/usr/bin/pr")),
    d("which", "/usr/bin/which", Set(FileRead), Origin.Curated("asks access(X_OK)"), probesExec = true)
  )
