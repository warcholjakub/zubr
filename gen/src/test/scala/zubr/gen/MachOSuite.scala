package zubr.gen

import java.nio.{ByteBuffer, ByteOrder}
import java.nio.charset.StandardCharsets.UTF_8
import Fs.*

/** Builds minimal Mach-O images for tests. */
object MachOImage:
  private val dylibCmds = Map("load" -> 0xC, "weak" -> 0x80000018, "reexport" -> 0x8000001F)

  def thin(dylibs: List[(String, String)], order: ByteOrder = ByteOrder.LITTLE_ENDIAN): Array[Byte] =
    val cmds = dylibs.map { (kind, name) =>
      val nameBytes = name.getBytes(UTF_8)
      val size      = (24 + nameBytes.length + 1 + 7) / 8 * 8
      val b         = ByteBuffer.allocate(size).order(order)
      b.putInt(dylibCmds(kind)).putInt(size).putInt(24).putInt(0).putInt(0).putInt(0).put(nameBytes)
      b.array()
    }
    val other = ByteBuffer.allocate(16).order(order).putInt(0x19).putInt(16).array() // LC_SEGMENT_64 stub, ignored
    val all   = other :: cmds
    val h     = ByteBuffer.allocate(32).order(order)
    h.putInt(0xFEEDFACF).putInt(0x0100000C).putInt(0).putInt(2).putInt(all.size).putInt(all.map(_.length).sum)
    h.array() ++ all.flatten

  /** Thin LE image whose only command is LC_CODE_SIGNATURE pointing at a SuperBlob with an entitlements blob. */
  def signed(entitlementsXml: String): Array[Byte] =
    val xml   = entitlementsXml.getBytes(UTF_8)
    val blob  = ByteBuffer.allocate(8 + xml.length).order(ByteOrder.BIG_ENDIAN).putInt(0xFADE7171).putInt(8 + xml.length).put(xml).array()
    val sb    = ByteBuffer.allocate(20).order(ByteOrder.BIG_ENDIAN).putInt(0xFADE0CC0).putInt(20 + blob.length).putInt(1)
      .putInt(5).putInt(20).array() ++ blob
    val sigAt = 32 + 16
    val cmd   = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).putInt(0x1D).putInt(16).putInt(sigAt).putInt(sb.length).array()
    val h     = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN)
    h.putInt(0xFEEDFACF).putInt(0x0100000C).putInt(0).putInt(2).putInt(1).putInt(16)
    h.array() ++ cmd ++ sb

  def fat(slices: List[Array[Byte]]): Array[Byte] =
    val headerSize = 8 + 20 * slices.size
    val offsets    = slices.scanLeft(headerSize)(_ + _.length).init
    val h          = ByteBuffer.allocate(headerSize).order(ByteOrder.BIG_ENDIAN)
    h.putInt(0xCAFEBABE).putInt(slices.size)
    slices.zip(offsets).foreach((s, o) => h.putInt(0x0100000C).putInt(0).putInt(o).putInt(s.length).putInt(0))
    h.array() ++ slices.flatten

class MachOSuite extends munit.FunSuite:
  import MachOImage.*

  test("thin little-endian image: load, weak and re-export dylibs, other commands ignored"):
    val p = file(dir(), "bin", thin(List("load" -> "/usr/lib/libA.dylib", "weak" -> "/usr/lib/libB.dylib",
      "reexport" -> "/usr/lib/libC.dylib")))
    assertEquals(MachO.linkedDylibs(p), Right(Set("/usr/lib/libA.dylib", "/usr/lib/libB.dylib", "/usr/lib/libC.dylib")))

  test("big-endian thin image"):
    val p = file(dir(), "bin", thin(List("load" -> "/usr/lib/libA.dylib"), ByteOrder.BIG_ENDIAN))
    assertEquals(MachO.linkedDylibs(p), Right(Set("/usr/lib/libA.dylib")))

  test("universal image: union over all slices (a shim may hide in one arch)"):
    val p = file(dir(), "bin", fat(List(thin(List("load" -> "/a.dylib")), thin(List("load" -> "/usr/lib/libxcselect.dylib")))))
    assertEquals(MachO.linkedDylibs(p), Right(Set("/a.dylib", "/usr/lib/libxcselect.dylib")))

  test("truncated or lying headers are errors, not exceptions or partial results"):
    val good = thin(List("load" -> "/usr/lib/libA.dylib"))
    val d    = dir()
    for (name, bytes) <- List(
        "truncated" -> good.take(40),
        "header only" -> good.take(32),
        "huge sizeofcmds" -> { val b = good.clone(); ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN).putInt(20, Int.MaxValue); b },
        "fat slice beyond EOF" -> fat(List(good)).take(30),
        "not mach-o" -> "#!/bin/sh\n".getBytes(UTF_8))
    do assert(MachO.linkedDylibs(file(d, name.replace(' ', '_'), bytes)).isLeft, name)

  test("entitlement keys from the embedded signature; unsigned images have none"):
    val xml = """<?xml version="1.0"?><plist><dict><key>com.apple.security.network.client</key><true/>""" +
      """<key>keychain-access-groups</key><array><string>X.y</string></array></dict></plist>"""
    val d = dir()
    assertEquals(MachO.entitlements(file(d, "signed", signed(xml))),
      Right(Set("com.apple.security.network.client", "keychain-access-groups")))
    assertEquals(MachO.entitlements(file(d, "unsigned", thin(List("load" -> "/a.dylib")))), Right(Set.empty[String]))

  test("a signature pointing outside the file is an error"):
    val b = signed("<key>x</key>")
    ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN).putInt(32 + 8, 1_000_000) // dataoff
    assert(MachO.entitlements(file(dir(), "bad", b)).isLeft)

  test("real entitlements: ping has network.client (macOS)"):
    assume(isMac && java.nio.file.Files.exists(java.nio.file.Path.of("/sbin/ping")), "macOS only")
    assert(MachO.entitlements(java.nio.file.Path.of("/sbin/ping")).toOption.get.exists(_.startsWith("com.apple.security.network")))

  test("real system binaries (macOS)"):
    assume(isMac, "macOS only")
    assert(MachO.linkedDylibs(java.nio.file.Path.of("/bin/ls")).toOption.get.exists(_.contains("libSystem")))
    assert(MachO.linkedDylibs(java.nio.file.Path.of("/usr/bin/git")).toOption.get.contains(MachO.XcselectDylib))
