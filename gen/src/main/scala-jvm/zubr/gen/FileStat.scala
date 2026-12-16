package zubr.gen

import java.nio.file.{Files, Path}
import java.nio.file.attribute.FileTime
import java.util.concurrent.TimeUnit

/** ctime (last status change) of a file: not in BasicFileAttributes, and `creationTime` is the birth time on
 *  macOS. A rewrite can restore mtime, never ctime. JVM: the "unix:" view.
 */
private[gen] object FileStat:
  def ctimeNs(p: Path): Long = Files.getAttribute(p, "unix:ctime").asInstanceOf[FileTime].to(TimeUnit.NANOSECONDS)
