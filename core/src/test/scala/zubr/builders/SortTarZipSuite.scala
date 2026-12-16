package zubr.builders

import zubr.*
import zubr.testkit.CompileHarness
import zubr.testkit.CompileHarness.{cc, safe}

/** Typed sort, tar and zip, against the MiniCmd fixture (the shape codegen emits). */
class SortTarZipSuite extends munit.FunSuite:
  private val fixture = CompileHarness.resource("/fixtures/MiniCmd.scala")

  private def main(body: String) =
    s"""import zubr.*
       |object Main:
       |  def main(args: Array[String]): Unit =
       |    val d = java.nio.file.Files.createTempDirectory("m6").toString
       |    def put(n: String, s: String) = java.nio.file.Files.writeString(java.nio.file.Path.of(d, n), s)
       |    def get(n: String) = java.nio.file.Files.readString(java.nio.file.Path.of(d, n))
       |$body""".stripMargin

  private def okRun(name: String, body: String, expected: String, flags: List[String] = cc)(using munit.Location) =
    test(name):
      CompileHarness.run(main(body), flags, List(fixture)) match
        case Left(errs) => fail(s"did not compile: $errs")
        case Right(out) => assertEquals(out.trim, expected)

  private def failCompile(name: String, code: String, expected: String, flags: List[String] = cc, absent: String = "\u0000")(using munit.Location) =
    test(name):
      val r = CompileHarness.compile(code, flags, List(fixture))
      assert(!r.ok, s"$name compiled")
      assert(r.errors.exists(_.contains(expected)), r.errors)
      assert(!r.errors.exists(_.contains(absent)), s"misleading message present: ${r.errors}")

  // ---- sort ----
  okRun("sort: numeric, reverse, unique, output file",
    """    put("n.txt", "10\n2\n33\n2\n")
      |    Caps.grant[FileRead & FileWrite] { cmd.sort(s"$d/n.txt").numeric.reverse.unique.output(s"$d/out.txt").run() }
      |    println(get("out.txt").trim.replace('\n', ','))""".stripMargin,
    "33,10,2")

  failCompile("sort: run with only FileRead (temp files need FileWrite)",
    main("""    Caps.grant[FileRead] { cmd.sort("f").run() }"""), "(FileWrite missing)")

  test("sort argv: flags first, -o, then files; steps are idempotent"):
    val q = SortQuery.start("/usr/bin/sort", List("a", "b")).unique.numeric.numeric.output("o")
    assertEquals(q.argv, Vector("-u", "-n", "-o", "o", "a", "b"))

  test("sort argv: -t (last wins) and -k (repeatable, in order) before -o and the files"):
    val q = SortQuery.start("/usr/bin/sort", List("a")).separator(';').key("2,2n").separator(',').key("1").reverse
    assertEquals(q.argv, Vector("-r", "-t", ",", "-k", "2,2n", "-k", "1", "a"))

  test("sort key and separator are checked: what sort itself would refuse (field or start column 0, NUL, non-ASCII)"):
    // as /usr/bin/sort decides (probed against it)
    for good <- List("1", "2,2", "2,2n", "1.3,1.5", "3nr", "2b,3.4M", "10V", "2,2.0", "1.1", "01", "1.01", "2,02", "1,1.00",
        "1nn", "1n,2n", "1R,2R", "1bdfirn", "1nr,2bn", "18446744073709551615", "1.18446744073709551615",
        "000000000000000000000000001", "1,1.0000000000000000000000000") do
      SortQuery.start("/usr/bin/sort", Nil).key(good)
    for bad <- List("", "-n", "0x", "2,", ",3", "1 2", "2;3", "--compress-program=sh", "0", "00", "1.0", "1.00", "0,1",
        "1,0", "2,0.5", "1b.2", "1nM", "1Mn", "1gn", "1hV", "1Rn", "1n,2M", "1nr,2g", "18446744073709551616",
        "1.18446744073709551616", "1,18446744073709551616", "1,1.18446744073709551616") do
      intercept[IllegalArgumentException](SortQuery.start("/usr/bin/sort", Nil).key(bad))
    // the command runs in the C locale, where sort takes one byte: a non-ASCII separator is "Invalid argument"
    for c <- List('\u0000', 'é', '\u2028') do
      intercept[IllegalArgumentException](SortQuery.start("/usr/bin/sort", Nil).separator(c))
    SortQuery.start("/usr/bin/sort", Nil).separator('\t').separator(';').separator('~')

  // dropping -t or -k (or both) would change the output
  okRun("sort: by a numeric field after a separator, reading stdin (ExecOptions)",
    """    val r = Caps.grant[FileRead & FileWrite] {
      |      cmd.sort().separator(',').key("2,2n").run()(using summon[Has[FileRead]], summon[Has[FileWrite]],
      |        ExecOptions(stdin = Some("a,10\nc,100\nb,9\n")))
      |    }
      |    println(r.stdout.trim.replace('\n', ' '))""".stripMargin,
    "b,9 a,10 c,100")

  // ---- tar ----
  okRun("tar: create (gzip), list, extract round trip",
    """    put("a.txt", "A"); put("b.txt", "B"); java.nio.file.Files.createDirectory(java.nio.file.Path.of(d, "x"))
      |    Caps.grant[FileRead & FileWrite] {
      |      cmd.tar.create(s"$d/t.tgz", s"$d/a.txt", s"$d/b.txt").gzip.run()
      |      cmd.tar.extract(s"$d/t.tgz", s"$d/x").run()
      |    }
      |    val listed = Caps.grant[FileRead] { cmd.tar.list(s"$d/t.tgz").run().stdout }
      |    println(listed.linesIterator.map(_.split('/').last).toList.sorted.mkString(",") + " " +
      |      java.nio.file.Files.readString(java.nio.file.Path.of(d, "x", d.stripPrefix("/"), "a.txt")))""".stripMargin,
    "a.txt,b.txt A")

  failCompile("tar: list needs FileRead", main("""    cmd.tar.list("t.tar").run()"""), "cmd.tar.list(...).run() requires FileRead")
  failCompile("tar: create needs FileWrite too", main("""    Caps.grant[FileRead] { cmd.tar.create("t.tar", "a").run() }"""),
    "(FileWrite missing)")
  failCompile("tar: extract needs FileWrite too", main("""    Caps.grant[FileRead] { cmd.tar.extract("t.tar", "x").run() }"""),
    "(FileWrite missing)")
  failCompile("tar: raw needs Unrestricted",
    main("""    Caps.grant[FileRead & FileWrite] { cmd.tar.raw("-cf", "t.tar", "--use-compress-program=sh", "a") }"""),
    "cmd.tar.raw(...) passes raw flags")

  test("tar argv per mode and compression"):
    assertEquals(TarQuery.list("/usr/bin/tar", "t.tbz").bzip2.argv, Vector("-t", "-j", "-f", "t.tbz"))
    assertEquals(TarQuery.create("/usr/bin/tar", "t.txz", List("a", "b")).xz.argv, Vector("-c", "-J", "-f", "t.txz", "a", "b"))
    assertEquals(TarQuery.extract("/usr/bin/tar", "t.tgz", "dir").gzip.argv, Vector("-x", "-z", "-f", "t.tgz", "-C", "dir"))
    assertEquals(TarQuery.create("/usr/bin/tar", "t", List("a")).gzip.xz.argv, Vector("-c", "-J", "-f", "t", "a")) // last wins

  // ---- zip ----
  okRun("zip: recursive, quiet",
    """    java.nio.file.Files.createDirectories(java.nio.file.Path.of(d, "dir", "sub")); put("dir/sub/f.txt", "F")
      |    val r = Caps.grant[FileRead & FileWrite] { cmd.zip(s"$d/z.zip", s"$d/dir").recursive.quiet.run() }
      |    val zf = java.util.zip.ZipFile(s"$d/z.zip")
      |    val names = scala.jdk.CollectionConverters.EnumerationHasAsScala(zf.entries).asScala.map(_.getName.split('/').last).toList
      |    println(s"exit=${r.exitCode} out='${r.stdout}' has f.txt=${names.contains("f.txt")}")""".stripMargin,
    "exit=0 out='' has f.txt=true")

  failCompile("zip: needs FileRead & FileWrite", main("""    Caps.grant[FileWrite] { cmd.zip("z.zip", "a").run() }"""), "(FileRead missing)")

  test("zip argv"):
    assertEquals(ZipQuery.start("/usr/bin/zip", "z.zip", List("a", "b")).quiet.recursive.argv, Vector("-q", "-r", "z.zip", "a", "b"))

  // ---- shared rules ----
  // regression: with a two-step Caps.grant, a call ending the block reported the first using parameter's message
  failCompile("message names the missing permission even when the call is the grant block's result (command)",
    main("""    Caps.grant[FileRead & FileWrite] { cmd.curl("x") }"""), "(NetAccess missing)", absent = "(FileRead missing)")
  failCompile("message names the missing permission even when the call is the grant block's result (builder)",
    main("""    Caps.grant[FileRead] { cmd.zip("z.zip", "a").run() }"""), "(FileWrite missing)", absent = "(FileRead missing)")

  test("bsdtar runs an external filter for some formats it detects; none is reachable from the child PATH"):
    // libarchive falls back to running a program for these (seen: "unable to run program \"lrzip -d -q\"").
    // Exec gives the child PATH=/usr/bin:/bin, where none of them exists (SIP keeps it that way). If Apple ever
    // ships one, this fails: then list/extract must stop accepting arbitrary archives without Unrestricted.
    val magics: List[(String, Array[Byte])] = List(
      "lrzip" -> "LRZI".getBytes, "lzop" -> Array(0x89, 'L', 'Z', 'O', 0, '\r', '\n', 0x1a, '\n').map(_.toByte),
      "grzip" -> "GRZipII\u0000\u0002\u0004:)".getBytes("ISO-8859-1"), "lz4" -> Array(0x04, 0x22, 0x4d, 0x18).map(_.toByte),
      "zstd" -> Array(0x28, 0xb5, 0x2f, 0xfd).map(_.toByte), "lzip" -> "LZIP".getBytes)
    val d = java.nio.file.Files.createTempDirectory("tar-filters")
    for (tool, magic) <- magics do
      assert(!List("/usr/bin", "/bin").exists(p => java.nio.file.Files.exists(java.nio.file.Path.of(p, tool))), s"$tool is on the child PATH")
      val f = java.nio.file.Files.write(d.resolve(s"a.$tool"), magic ++ Array.fill[Byte](64)(0))
      // Unrestricted: only the child's PATH is under test here (tar.list's own sandbox would also refuse the exec)
      val r = Exec.run(Exec.target("/usr/bin/tar", "Unrestricted"), TarQuery.list("/usr/bin/tar", f.toString).argv, ExecOptions.Default)
      assert(!r.ok, s"$tool: tar listed it: ${r.stdout}")

  test("positional values that the tool would parse as options or archive includes are rejected with a hint"):
    val cases: List[(String, () => Any)] = List(
      "sort file" -> (() => SortQuery.start("/usr/bin/sort", List("--compress-program=sh"))),
      "sort obsolete +pos key" -> (() => SortQuery.start("/usr/bin/sort", List("+1"))),
      "sort output" -> (() => SortQuery.start("/usr/bin/sort", Nil).output("-")),
      "tar archive" -> (() => TarQuery.list("/usr/bin/tar", "-")),
      "tar file" -> (() => TarQuery.create("/usr/bin/tar", "t.tar", List("--checkpoint-action=exec=sh"))),
      "tar @include" -> (() => TarQuery.create("/usr/bin/tar", "t.tar", List("@other.tar"))),
      "tar into" -> (() => TarQuery.extract("/usr/bin/tar", "t.tar", "-P")),
      "zip archive" -> (() => ZipQuery.start("/usr/bin/zip", "-TT=sh", Nil)),
      "zip file" -> (() => ZipQuery.start("/usr/bin/zip", "z.zip", List("-T"))),
      "empty" -> (() => ZipQuery.start("/usr/bin/zip", "", Nil)))
    for (name, f) <- cases do
      val e = intercept[IllegalArgumentException](f())
      assert(e.getMessage.contains("./") || name == "empty", s"$name: ${e.getMessage}")

  test("no combination of steps emits a flag that runs another program"):
    val forbidden = Set("--compress-program", "-I", "--use-compress-program", "-T", "-TT", "--unzip-command", "-P", "--lrzip",
      "--lzop", "--grzip", "--lz4", "--zstd")
    val argvs =
      List(SortQuery.start("s", List("f")).numeric.reverse.unique.output("o").separator('\t').key("2,2n").argv,
        TarQuery.create("t", "a", List("f")).gzip.argv, TarQuery.create("t", "a", List("f")).bzip2.argv,
        TarQuery.create("t", "a", List("f")).xz.argv, TarQuery.extract("t", "a", "d").argv, TarQuery.list("t", "a").argv,
        ZipQuery.start("z", "a", List("f")).recursive.quiet.argv)
    for a <- argvs do assert(a.forall(x => !forbidden.exists(f => x == f || x.startsWith(f + "="))), a)

  // ---- agents ----
  test("agent code can use all three builders in safe mode"):
    val r = CompileHarness.compile(
      """import zubr.*
        |object Task:
        |  def go(d: String)(using Has[FileRead], Has[FileWrite]): Int =
        |    cmd.sort(s"$d/a").numeric.output(s"$d/b").run().exitCode +
        |      cmd.tar.create(s"$d/t.tgz", s"$d/b").gzip.run().exitCode +
        |      cmd.tar.list(s"$d/t.tgz").run().exitCode +
        |      cmd.zip(s"$d/z.zip", s"$d/b").quiet.run().exitCode""".stripMargin,
      safe, List(fixture))
    assert(r.ok, r.errors)
