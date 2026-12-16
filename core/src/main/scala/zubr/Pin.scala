package zubr

import java.nio.file.{Files, Path}
import java.nio.file.attribute.FileTime
import java.util.concurrent.ConcurrentHashMap

/** `zubr gen --pin`: a binary runs only while its sha256 is the one `zubr gen` analysed (after `brew upgrade` the
 *  inferred permissions may not fit), re-hashed only when its stamp changes. It guards against mistakes, not an
 *  attacker: the file can change between check and exec, and interpreters and libraries are not pinned.
 */
private[zubr] object Pin:
  private final case class Stamp(size: Long, mtime: FileTime, ctime: FileTime, ino: Any, dev: Any)

  /** Real path -> stamp and sha256 of the content last seen there. */
  private val seen = ConcurrentHashMap[String, (Stamp, String)]()

  def sha256(path: String): String =
    val md  = java.security.MessageDigest.getInstance("SHA-256")
    val in  = Files.newInputStream(Path.of(path)) // follows symlinks
    try
      val buf = new Array[Byte](1 << 16)
      var n   = in.read(buf)
      while n >= 0 do
        md.update(buf, 0, n)
        n = in.read(buf)
    finally in.close()
    java.util.HexFormat.of().formatHex(md.digest())

  /** `path`, if the file it resolves to still has sha256 `expected`; otherwise SecurityException. */
  def checked(path: String, expected: String): String =
    val (real, stamp) =
      try
        val r = Path.of(path).toRealPath()
        (r.toString, stampOf(r))
      catch
        case e: java.io.IOException =>
          throw SecurityException(s"zubr: $path is pinned but cannot be read ($e); regenerate: zubr gen --pin")
    val actual = Option(seen.get(real)).collect { case (s, h) if s == stamp => h }.getOrElse {
      val h =
        try sha256(real)
        catch case e: java.io.IOException => throw SecurityException(s"zubr: cannot hash pinned $path ($e)")
      seen.put(real, (stamp, h))
      h
    }
    if actual != expected then
      val via = if real != path then s" (resolves to $real)" else ""
      throw SecurityException(
        s"zubr: $path$via changed since `zubr gen` (sha256 ${expected.take(12)}… → ${actual.take(12)}…): " +
          "its permissions were inferred for the old binary; regenerate: zubr gen --pin")
    path

  private def stampOf(p: Path): Stamp =
    val a = Files.readAttributes(p, "unix:size,lastModifiedTime,ctime,ino,dev")
    Stamp(a.get("size").asInstanceOf[Long], a.get("lastModifiedTime").asInstanceOf[FileTime],
      a.get("ctime").asInstanceOf[FileTime], a.get("ino"), a.get("dev"))
