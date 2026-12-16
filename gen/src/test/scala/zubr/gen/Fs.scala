package zubr.gen

import java.nio.file.{Files, Path}
import java.nio.file.attribute.PosixFilePermissions

/** Shared test helpers (temp files land in target/test-tmp, see build.sbt). */
object Fs:
  def dir(prefix: String = "m3"): Path = Files.createTempDirectory(prefix)

  def file(d: Path, name: String, body: String | Array[Byte] = "#!/bin/sh\n", mode: String = "rwxr-xr-x"): Path =
    val p = d.resolve(name)
    body match
      case s: String      => Files.writeString(p, s)
      case b: Array[Byte] => Files.write(p, b)
    Files.setPosixFilePermissions(p, PosixFilePermissions.fromString(mode))
    p

  def link(d: Path, name: String, to: Path | String): Path =
    Files.createSymbolicLink(d.resolve(name), to match { case p: Path => p; case s: String => Path.of(s) })

  def wrapper(d: Path, name: String, target: String): Path =
    file(d, name, s"#!/bin/sh\nexec $target \"$$@\"\n")

  def real(p: String): String = Path.of(p).toRealPath().toString

  val isMac: Boolean = System.getProperty("os.name").startsWith("Mac")
