package zubr.gen

import java.io.IOException
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path}

/** What kind of file an executable is, and whether a script is a thin wrapper. */
object FileKind:
  private val Shells = Set("sh", "bash", "zsh", "dash", "ksh")

  def detect(p: Path): ExeKind =
    readHead(p, 4096) match
      case None       => ExeKind.Unreadable
      case Some(head) =>
        def u(i: Int) = if i < head.length then head(i) & 0xFF else -1
        val magic = (u(0), u(1), u(2), u(3))
        magic match
          case (0xCF | 0xCE, 0xFA, 0xED, 0xFE) | (0xFE, 0xED, 0xFA, 0xCF | 0xCE) => ExeKind.MachO
          case (0xCA, 0xFE, 0xBA, 0xBE | 0xBF) =>
            val n = (u(4) << 24) | (u(5) << 16) | (u(6) << 8) | u(7)
            if head.length >= 8 && n > 0 && n < 20 then ExeKind.MachO else ExeKind.Other // else: Java class file
          case ('#', '!', _, _) =>
            val line = String(head.drop(2).takeWhile(b => b != '\n' && b != '\r'), UTF_8)
            ExeKind.Script(interpreter(line))
          case _ => ExeKind.Other

  /** Interpreter name from a shebang line (without `#!`): basename of the program, or what `env` runs. */
  def interpreter(shebang: String): String =
    shebang.trim.split("\\s+").toList.filter(_.nonEmpty) match
      case Nil => ""
      case prog :: rest =>
        val base = basename(prog)
        if base != "env" then base
        else
          def skip(ts: List[String]): List[String] = ts match
            case ("-u" | "-P" | "-C") :: _ :: more => skip(more)
            case t :: more if t.startsWith("-")     => skip(more)
            case t :: more if t.contains('=')       => skip(more) // VAR=value
            case other                              => other
          skip(rest).headOption.map(basename).getOrElse("env")

  private val Abs      = """(/[^\s"'$`\\;|&<>(){}\[\]*?~!#]+)"""
  private val Args     = """\s+"\$@""""
  private val Wrappers = List(
    s"""exec\\s+$Abs$Args""",
    s"""exec\\s+"$Abs"$Args""",
    s"""exec\\s+'$Abs'$Args""",
    s""""$Abs"$Args"""
  ).map(_.r)

  /** Target of a thin shell wrapper — strictly a shell script whose ONLY command is `exec /abs/path "$@"`
   *  (or the bare `"/abs/path" "$@"`), after removing blank lines and comments. Anything more (env changes,
   *  fixed extra arguments, functions, other commands, variables) could add effects, so it stays a script.
   */
  def wrapperTarget(p: Path): Option[String] =
    detect(p) match
      case ExeKind.Script(i) if Shells(i) =>
        readHead(p, 64 * 1024 + 1).filter(b => b.length <= 64 * 1024 && !b.contains(0.toByte)).flatMap { bytes =>
          String(bytes, UTF_8).linesIterator.drop(1).map(_.trim).filter(l => l.nonEmpty && !l.startsWith("#")).toList match
            case List(only) =>
              Wrappers.iterator.flatMap(_.unapplySeq(only)).nextOption().flatMap(_.headOption).filter { t =>
                val tp = Path.of(t)
                Files.isRegularFile(tp) && Files.isExecutable(tp)
              }
            case _ => None
        }
      case _ => None

  private def basename(s: String): String = s.substring(s.lastIndexOf('/') + 1)

  private def readHead(p: Path, n: Int): Option[Array[Byte]] =
    try
      val in = Files.newInputStream(p)
      try Some(in.readNBytes(n))
      finally in.close()
    catch case _: IOException => None
