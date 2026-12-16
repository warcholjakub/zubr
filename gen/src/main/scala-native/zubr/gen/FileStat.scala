package zubr.gen

import java.io.IOException
import java.nio.file.Path
import scala.scalanative.posix.sys.stat
import scala.scalanative.posix.sys.statOps.statOps
import scala.scalanative.posix.timeOps.*
import scala.scalanative.unsafe.*

/** ctime (last status change) of a file: not in BasicFileAttributes, and `creationTime` is the birth time on
 *  macOS. A rewrite can restore mtime, never ctime. Native: stat(2), as its javalib does.
 */
private[gen] object FileStat:
  def ctimeNs(p: Path): Long = Zone.acquire { implicit z =>
    val buf = alloc[stat.stat]()
    if stat.stat(toCString(p.toString), buf) != 0 then throw IOException(s"stat failed: $p")
    buf.st_ctim.tv_sec.toLong * 1_000_000_000L + buf.st_ctim.tv_nsec.toLong
  }
