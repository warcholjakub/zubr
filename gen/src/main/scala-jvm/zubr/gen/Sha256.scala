package zubr.gen

import java.nio.file.{Files, Path}

/** sha256 (hex): what `zubr gen --pin` records and zubr.Pin checks, and the key of `zubr run`'s commands jar.
 *  JVM: MessageDigest. The native build has its own (scala-native/), checked against this one by NativeSuite.
 */
private[zubr] object Sha256:
  /** @param data the bytes
   *  @return their sha256, hex
   */
  def bytes(data: Array[Byte]): String =
    java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(data))

  /** @param path a file (symlinks are followed)
   *  @return the sha256 of the file it resolves to, hex
   */
  def file(path: String): String = bytes(Files.readAllBytes(Path.of(path).toRealPath()))
