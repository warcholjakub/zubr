package zubr.gen

import java.io.IOException
import java.nio.{ByteBuffer, ByteOrder}
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Path, StandardOpenOption}
import scala.collection.mutable.ListBuffer

/** Minimal Mach-O reader: linked dylibs and code-signing entitlement keys, over all slices of a universal binary.
 *  Pure JVM on purpose — `otool`/`nm`/`dyld_info` are xcrun shims (missing without the Command Line Tools) and
 *  `codesign -d` per binary is slow.
 */
object MachO:
  val XcselectDylib = "/usr/lib/libxcselect.dylib"

  // LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB
  private val dylibCmds   = Set(0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023)
  private val CodeSigCmd  = 0x1D
  private val MaxCmdBytes = 16 * 1024 * 1024
  private val MaxSigBytes = 64 * 1024 * 1024
  private val MaxSlices   = 20 // like file(1)/08: CAFEBABE with a large count is a Java class file
  private val SuperBlob   = 0xFADE0CC0
  private val EntBlob     = 0xFADE7171
  private val EntSlot     = 5

  private final class Malformed(msg: String) extends Exception(msg)
  private final case class Slice(dylibs: List[String], codeSig: Option[(Long, Int)])
  private type Reader = (Long, Int) => ByteBuffer

  def linkedDylibs(path: Path): Either[String, Set[String]] =
    withSlices(path)((_, slices) => slices.flatMap(_.dylibs).toSet)

  /** Entitlement keys from the embedded code signature (XML slot), union over slices; unsigned ⇒ empty. */
  def entitlements(path: Path): Either[String, Set[String]] =
    withSlices(path)((read, slices) => slices.flatMap(_.codeSig).flatMap((off, size) => entitlementKeys(read, off, size)).toSet)

  private val KeyRe = """<key>([^<]+)</key>""".r

  private def entitlementKeys(read: Reader, off: Long, size: Int): List[String] =
    if size < 12 || size > MaxSigBytes then throw Malformed(s"bad code signature size $size")
    val sig = read(off, size) // big-endian by definition
    if sig.getInt(0) != SuperBlob then throw Malformed("code signature is not a SuperBlob")
    val count = sig.getInt(8)
    if count < 0 || 12L + 8L * count > size then throw Malformed("bad SuperBlob index")
    (0 until count).toList.flatMap { i =>
      val tpe  = sig.getInt(12 + 8 * i)
      val bOff = sig.getInt(16 + 8 * i)
      if tpe != EntSlot then Nil
      else
        if bOff < 0 || bOff.toLong + 8 > size then throw Malformed("entitlements blob outside the signature")
        val len = sig.getInt(bOff + 4)
        if sig.getInt(bOff) != EntBlob || len < 8 || bOff.toLong + len > size then throw Malformed("bad entitlements blob")
        val xml = String((8 until len).map(j => sig.get(bOff + j)).toArray, UTF_8)
        KeyRe.findAllMatchIn(xml).map(_.group(1).trim).toList
    }

  private def withSlices[A](path: Path)(f: (Reader, List[Slice]) => A): Either[String, A] =
    try
      val ch = FileChannel.open(path, StandardOpenOption.READ)
      try
        val size = ch.size()
        val read: Reader = (off, n) =>
          if off < 0 || n < 0 || off + n > size then throw Malformed(s"read of $n bytes at $off past end ($size)")
          val b   = ByteBuffer.allocate(n)
          var pos = off
          while b.hasRemaining do
            val r = ch.read(b, pos)
            if r < 0 then throw Malformed("unexpected end of file")
            pos += r
          b.flip()
          b
        val slices = read(0, 4).order(ByteOrder.BIG_ENDIAN).getInt match
          case m @ (0xCAFEBABE | 0xCAFEBABF) =>
            val is64 = m == 0xCAFEBABF
            val n    = read(4, 4).getInt
            if n <= 0 || n >= MaxSlices then throw Malformed(s"universal header with $n slices")
            val archSize = if is64 then 32 else 20
            val archs    = read(8, n * archSize)
            (0 until n).toList.map { i =>
              val off = if is64 then archs.getLong(i * archSize + 8) else archs.getInt(i * archSize + 8) & 0xFFFFFFFFL
              thin(read, off)
            }
          case _ => List(thin(read, 0))
        Right(f(read, slices))
      finally ch.close()
    catch
      case e: Malformed   => Left(e.getMessage)
      case e: IOException => Left(e.toString)

  private def thin(read: Reader, off: Long): Slice =
    val m = read(off, 4)
    val (order, is64) = (m.get(0) & 0xFF, m.get(1) & 0xFF, m.get(2) & 0xFF, m.get(3) & 0xFF) match
      case (0xCF, 0xFA, 0xED, 0xFE) => (ByteOrder.LITTLE_ENDIAN, true)
      case (0xCE, 0xFA, 0xED, 0xFE) => (ByteOrder.LITTLE_ENDIAN, false)
      case (0xFE, 0xED, 0xFA, 0xCF) => (ByteOrder.BIG_ENDIAN, true)
      case (0xFE, 0xED, 0xFA, 0xCE) => (ByteOrder.BIG_ENDIAN, false)
      case _                        => throw Malformed(s"no Mach-O magic at offset $off")
    val hdrSize = if is64 then 32 else 28
    val hdr     = read(off, hdrSize).order(order)
    val ncmds   = hdr.getInt(16)
    val total   = hdr.getInt(20)
    if ncmds < 0 || total < 0 || total > MaxCmdBytes then throw Malformed(s"bad load command table ($ncmds, $total)")
    val cmds    = read(off + hdrSize, total).order(order)
    val dylibs  = ListBuffer.empty[String]
    var codeSig = Option.empty[(Long, Int)]
    var p       = 0
    for _ <- 0 until ncmds do
      if p + 8 > total then throw Malformed("load commands overrun their table")
      val cmd  = cmds.getInt(p)
      val size = cmds.getInt(p + 4)
      if size < 8 || p.toLong + size > total then throw Malformed(s"bad load command size $size")
      if dylibCmds(cmd) then
        val nameOff = if size >= 24 then cmds.getInt(p + 8) else -1
        if nameOff < 24 || nameOff >= size then throw Malformed("bad dylib name offset")
        val bytes = (nameOff until size).iterator.map(i => cmds.get(p + i)).takeWhile(_ != 0).toArray
        dylibs += String(bytes, UTF_8)
      else if cmd == CodeSigCmd then
        if size < 16 then throw Malformed("bad LC_CODE_SIGNATURE")
        codeSig = Some((off + (cmds.getInt(p + 8) & 0xFFFFFFFFL), cmds.getInt(p + 12)))
      p += size
    Slice(dylibs.toList, codeSig)
