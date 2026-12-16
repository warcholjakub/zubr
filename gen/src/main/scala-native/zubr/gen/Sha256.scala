package zubr.gen

import java.nio.file.{Files, Path}
import scala.scalanative.unsafe.*
import scala.scalanative.unsigned.*

/** sha256 (hex) of bytes or of a file. Scala Native has no MessageDigest: this uses macOS CommonCrypto,
 *  part of libSystem (zubr's inference is macOS-only anyway). NativeSuite checks it against the JVM build.
 */
private[zubr] object Sha256:
  @extern private object CommonCrypto:
    def CC_SHA256(data: Ptr[Byte], len: CUnsignedInt, md: Ptr[Byte]): Ptr[Byte] = extern

  /** @param data the bytes
   *  @return their sha256, hex
   */
  def bytes(data: Array[Byte]): String =
    val out = new Array[Byte](32)
    val in  = if data.isEmpty then new Array[Byte](1) else data // `at(0)` needs an element; len stays 0
    CommonCrypto.CC_SHA256(in.at(0), data.length.toUInt, out.at(0))
    java.util.HexFormat.of().formatHex(out)

  /** @param path a file (symlinks are followed)
   *  @return the sha256 of the file it resolves to, hex
   */
  def file(path: String): String = bytes(Files.readAllBytes(Path.of(path).toRealPath()))
