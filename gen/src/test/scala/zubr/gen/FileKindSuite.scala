package zubr.gen

import java.nio.{ByteBuffer, ByteOrder}
import java.nio.charset.StandardCharsets.UTF_8
import Fs.*

class FileKindSuite extends munit.FunSuite:
  test("shebang interpreters"):
    val cases = List(
      "/bin/sh"                         -> "sh",
      " /bin/bash -e"                   -> "bash",
      "/usr/bin/env python3"            -> "python3",
      "/usr/bin/env -S python3 -u"      -> "python3",
      "/usr/bin/env -i FOO=1 BAR=2 node" -> "node",
      "/usr/bin/env -u HOME -P /x ruby" -> "ruby",
      "/usr/bin/env"                    -> "env",
      ""                                -> ""
    )
    for (line, want) <- cases do assertEquals(FileKind.interpreter(line), want, line)

  test("detect: script, Mach-O (thin, fat), 0-byte, ELF, Java class, unreadable"):
    val d = dir()
    assertEquals(FileKind.detect(file(d, "s", "#!/usr/bin/env perl -w\nprint 1\n")), ExeKind.Script("perl"))
    assertEquals(FileKind.detect(file(d, "thin", MachOImage.thin(Nil))), ExeKind.MachO)
    assertEquals(FileKind.detect(file(d, "fat", MachOImage.fat(List(MachOImage.thin(Nil))))), ExeKind.MachO)
    assertEquals(FileKind.detect(file(d, "empty", "")), ExeKind.Other)
    assertEquals(FileKind.detect(file(d, "elf", Array[Byte](0x7f, 'E', 'L', 'F', 2, 1, 1))), ExeKind.Other)
    val javaClass = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putInt(0xCAFEBABE).putInt(52).array()
    assertEquals(FileKind.detect(file(d, "Cls", javaClass)), ExeKind.Other)
    assertEquals(FileKind.detect(file(d, "noread", "#!/bin/sh\n", mode = "-wx------")), ExeKind.Unreadable)

  test("detect real /bin/ls (macOS)"):
    assume(isMac, "macOS only")
    assertEquals(FileKind.detect(java.nio.file.Path.of("/bin/ls")), ExeKind.MachO)

  // ---- thin wrappers: strict — the ONLY command must be exec of a fixed absolute path with "$@" ----
  private def wrap(body: String, shebang: String = "#!/bin/sh") = FileKind.wrapperTarget(file(dir(), "w", s"$shebang\n$body"))

  test("thin wrappers are recognised in their plain forms"):
    for body <- List(
        "exec /bin/ls \"$@\"\n",
        "# comment\n\n  exec \"/bin/ls\" \"$@\"  \n",
        "exec '/bin/ls' \"$@\"",
        "\"/bin/ls\" \"$@\"\n")
    do assertEquals(wrap(body), Some("/bin/ls"), body)
    assertEquals(wrap("exec /bin/ls \"$@\"\n", "#!/usr/bin/env bash"), Some("/bin/ls"))

  test("anything more than a bare exec is NOT a wrapper (would under-approximate)"):
    for body <- List(
        "export X=1\nexec /bin/ls \"$@\"\n",   // environment changes behaviour
        "exec /bin/ls -la \"$@\"\n",            // fixed extra arguments can add effects
        "exec /bin/ls \"$@\" -delete\n",
        "exec /bin/ls \"$@\"; rm -rf /tmp/x\n",
        "exec /bin/ls \"$@\" && echo hi\n",
        "exec $HOME/bin/ls \"$@\"\n",
        "exec \"$(dirname \"$0\")/ls\" \"$@\"\n",
        "exec bin/ls \"$@\"\n",                 // relative
        "exec -a foo /bin/ls \"$@\"\n",
        "exec /bin/ls $@\n",                    // unquoted: word splitting
        "exec /no/such/zubr \"$@\"\n",          // target must exist
        "f() { exec /bin/ls \"$@\"; }\nf \"$@\"\n",
        "exec /bin/ls \"$@\"\nexec /bin/cat \"$@\"\n")
    do assertEquals(wrap(body), None, body)

  test("non-shell interpreters and binary payloads are not wrappers"):
    assertEquals(wrap("exec /bin/ls \"$@\"\n", "#!/usr/bin/perl"), None)
    assertEquals(wrap("exec /bin/ls \"$@\"\n\u0000PK\u0003\u0004zip"), None) // coursier-style launcher
