package zubr.gen

import Req.*

class CatalogSuite extends munit.FunSuite:
  private def sys(name: String, path: String) = Exe(name, path, path, ExeKind.MachO)
  private val isMac = System.getProperty("os.name") == "Mac OS X"

  test("every entry cites a source and has at least one path or matches anywhere"):
    for e <- Catalog.entries do
      assert(e.source.nonEmpty, e.name)
      assert(e.anyPath || e.paths.nonEmpty, e.name)

  test("no duplicate names"):
    val dups = Catalog.entries.groupBy(_.name).collect { case (n, es) if es.size > 1 => n }
    assert(dups.isEmpty, dups)

  test("requirements are normalised (Unrestricted alone)"):
    for e <- Catalog.entries do assertEquals(Req.normalize(e.reqs), e.reqs, e.name)

  test("anyPath only on Unrestricted entries without a builder (a builder demands less than its binary)"):
    for e <- Catalog.entries if e.anyPath do
      assertEquals(e.reqs, Set(Unrestricted), e.name)
      assertEquals(e.builder, None, e.name)

  // ---- lookup ----
  test("lookup: a system Mach-O binary matches"):
    assertEquals(Catalog.lookup(sys("rm", "/bin/rm")).map(_.reqs), Some(Set(FileWrite)))

  test("batch and atrm schedule/remove jobs like at: Unrestricted"):
    for n <- List("at", "batch", "atrm") do
      assertEquals(Catalog.lookup(sys(n, s"/usr/bin/$n")).map(_.reqs), Some(Set(Unrestricted)), n)

  test("lookup: a same-named binary elsewhere does not match"):
    assertEquals(Catalog.lookup(sys("rm", "/opt/homebrew/bin/rm")), None)

  test("lookup: a user symlink to a system binary does not match (goes to inference)"):
    assertEquals(Catalog.lookup(Exe("rm", "/Users/x/bin/rm", "/bin/rm", ExeKind.MachO)), None)

  test("lookup: a shim script resolving to a system binary does not match"):
    assertEquals(Catalog.lookup(Exe("rm", "/Users/x/.shims/rm", "/bin/rm", ExeKind.Script("/bin/bash"))), None)

  test("lookup: a system path that resolves outside the system dirs does not match"):
    assertEquals(Catalog.lookup(Exe("rm", "/bin/rm", "/opt/elsewhere/rm", ExeKind.MachO)), None)

  test("lookup: a system path that is not Mach-O does not match"):
    assertEquals(Catalog.lookup(Exe("rm", "/bin/rm", "/bin/rm", ExeKind.Script("/bin/sh"))), None)

  test("lookup: a system symlink to another system binary matches (argv[0]-dependent tools like gunzip)"):
    assertEquals(Catalog.lookup(Exe("gunzip", "/usr/bin/gunzip", "/usr/bin/gzip", ExeKind.MachO)).map(_.reqs),
      Some(Set(FileRead, FileWrite)))

  test("lookup: a system path reached through a shim, trampoline or wrapper hop does not match"):
    for hop <- List(Hop.XcrunShim("/bin/rm"), Hop.ShTrampoline("/bin/rm"), Hop.ShellWrapper("/bin/rm")) do
      assertEquals(Catalog.lookup(Exe("rm", "/bin/rm", "/bin/rm", ExeKind.MachO, List(hop))), None, hop)
    assertEquals(Catalog.lookup(Exe("rm", "/bin/rm", "/bin/rm", ExeKind.MachO, List(Hop.Symlink("/bin/rm")))).map(_.reqs),
      Some(Set(FileWrite)))
    assertEquals(Catalog.lookup(Exe("git", "/usr/bin/git", "/x/git", ExeKind.MachO, List(Hop.XcrunShim("/x/git")))).map(_.reqs),
      Some(Set(Unrestricted)))

  test("lookup: builder entries match only the system binary"):
    assertEquals(Catalog.lookup(Exe("find", "/Users/x/bin/find", "/Users/x/bin/find", ExeKind.Script("/bin/sh"))), None)
    assertEquals(Catalog.lookup(sys("find", "/opt/homebrew/bin/find")), None)
    assertEquals(Catalog.lookup(sys("find", "/usr/bin/find")).flatMap(_.builder), Some("find"))

  test("lookup: Unrestricted entries match by name on any path, any kind (raising is always safe)"):
    assertEquals(Catalog.lookup(sys("node", "/opt/homebrew/bin/node")).map(_.reqs), Some(Set(Unrestricted)))
    assertEquals(Catalog.lookup(Exe("node", "/x/node", "/x/node", ExeKind.Script("/bin/sh"))).map(_.reqs), Some(Set(Unrestricted)))

  test("builders are attached to find, sort, tar, zip"):
    val withBuilder = Catalog.entries.filter(_.builder.isDefined).map(_.name).toSet
    assertEquals(withBuilder, Set("find", "sort", "tar", "zip"))

  test("sudo, doas, su, open, osascript, launchctl are Unrestricted"):
    for n <- List("sudo", "doas", "su", "open", "osascript", "launchctl") do
      assertEquals(Catalog.byName(n).map(_.reqs), Some(Set(Unrestricted)), n)

  test("probesExec: which, test and [ (they ask the kernel which files are executable); none spawns or is Unrestricted"):
    val probing = Catalog.entries.filter(_.probesExec)
    assertEquals(probing.map(_.name).toSet, Set("which", "test", "["))
    for e <- probing do assert(e.spawns.isEmpty && !e.reqs(Unrestricted), e)

  test("Infer carries what the sandbox needs from the catalog: fixed helpers and probesExec"):
    val infer = Infer(Left("no tools"))
    val mv = infer.define(sys("mv", "/bin/mv"))
    assertEquals((mv.spawns, mv.probesExec), (List("/bin/cp", "/bin/rm"), false))
    val which = infer.define(sys("which", "/usr/bin/which"))
    assertEquals((which.spawns, which.probesExec), (Nil, true))
    assertEquals(infer.define(sys("rm", "/bin/rm")).spawns, Nil)

  test("a command's requirements cover those of every fixed binary it spawns"):
    for e <- Catalog.entries; target <- e.spawns do
      val t = Catalog.entries.find(_.paths.contains(target))
      assert(t.isDefined, s"${e.name} spawns $target, which is not in the catalog")
      assert(Req.covers(e.reqs, t.get.reqs), s"${e.name} ${e.reqs} does not cover ${t.get.name} ${t.get.reqs}")

  // ---- regression against 97 hand-labelled commands ----
  // Letters: R read, W write, N network, S spawn, K kill/process, U unrestricted.
  private val labelled: List[(String, String)] =
    val json = ujson.read(scala.io.Source.fromResource("labelled-08.json").mkString)
    json("rows").arr.toList.map(r => r("name").str -> r("truth").str)

  /** Labelled R where the catalog deliberately has no FileRead (FileWrite does not imply it). Each needs a reason. */
  private val noFileReadByJudgement: Map[String, String] = Map(
    "rm"     -> "traversal listing is not counted as reading",
    "chmod"  -> "changes attributes, does not read contents",
    "tee"    -> "reads stdin only",
    "pbcopy" -> "reads stdin only",
    "nc"     -> "reads stdin only (no file arguments)",
    "ps"     -> "reads process information, covered by ProcessControl"
  )

  test("labelled set loaded"):
    assertEquals(labelled.size, 97)

  test("no curated entry under-approximates the labelled set"):
    val problems =
      for
        (name, truth) <- labelled
        e             <- Catalog.byName(name).toList
        problem       <- underApprox(e, truth)
      yield s"$name (truth $truth, curated ${e.reqs.mkString("+")}): $problem"
    assert(problems.isEmpty, problems.mkString("\n"))

  private def underApprox(e: Curated, truth: String): List[String] =
    if e.reqs(Unrestricted) then Nil
    else
      List(
        Option.when(truth == "U")("needs Unrestricted"),
        Option.when(truth.contains('R') && !e.reqs(FileRead) && !noFileReadByJudgement.contains(e.name))("missing FileRead"),
        Option.when(truth.contains('W') && !e.reqs(FileWrite))("missing FileWrite"),
        Option.when(truth.contains('N') && !e.reqs(NetAccess))("missing NetAccess"),
        Option.when(truth.contains('K') && !e.reqs(ProcessControl))("missing ProcessControl"),
        Option.when(truth.contains('S') && e.spawns.isEmpty)("spawns, but no fixed spawn targets declared")
      ).flatten

  test("the under-approximation check detects each kind of miss (mutation check)"):
    val base = Curated("x", Set(FileRead), "test")
    assertEquals(underApprox(base, "RW"), List("missing FileWrite"))
    assertEquals(underApprox(base, "RN"), List("missing NetAccess"))
    assertEquals(underApprox(base, "K"), List("missing ProcessControl"))
    assertEquals(underApprox(base, "U"), List("needs Unrestricted"))
    assertEquals(underApprox(base.copy(reqs = Set(FileWrite)), "RW"), List("missing FileRead"))
    assertEquals(underApprox(base.copy(name = "rm", reqs = Set(FileWrite)), "RW"), Nil)
    assert(underApprox(base.copy(reqs = Set(FileRead, FileWrite)), "RWS").exists(_.contains("spawns")))
    assertEquals(underApprox(base.copy(reqs = Set(FileRead, FileWrite), spawns = List("/bin/cp")), "RWS"), Nil)
    assertEquals(underApprox(base.copy(reqs = Set(Unrestricted)), "RWNS"), Nil)

  test("judgement exceptions are only for labelled-R commands the catalog lists without FileRead"):
    for (n, _) <- noFileReadByJudgement do
      val e = Catalog.byName(n)
      assert(e.isDefined && !e.get.reqs(FileRead) && !e.get.reqs(Unrestricted), s"stale exception: $n")

  test("how much of the labelled set the catalog covers (informational)"):
    val covered = labelled.count((n, _) => Catalog.byName(n).isDefined)
    println(s"catalog covers $covered/97 labelled commands")
    assert(covered >= 70, covered)

  test("non-Unrestricted entries exist at a declared path on this Mac"):
    assume(isMac, "macOS only")
    val missing = for e <- Catalog.entries if !e.anyPath && !e.paths.exists(p => java.io.File(p).canExecute) yield e.name
    assert(missing.isEmpty, missing)

  // ---- imports that run other programs or open apps must be declared ----
  private val spawnSymbols = Set(
    "_execve", "_execv", "_execvp", "_execvP", "_execl", "_execlp", "_execle",
    "_posix_spawn", "_posix_spawnp", "_system", "_popen", "_wordexp", "_OBJC_CLASS_$_NSTask", "_OBJC_CLASS_$_NSWorkspace"
  )
  private def isSpawnSymbol(s: String) =
    spawnSymbols(s) || s.startsWith("_LSOpen") || s.startsWith("_AESend") || s.startsWith("_xcselect_")

  /** Non-Unrestricted binaries that import a spawn symbol but are verified not to need it declared. */
  private val spawnImportByJudgement: Map[String, String] = Map()

  private def nmUndefined(path: String): Option[Set[String]] =
    val p = ProcessBuilder("/usr/bin/nm", "-u", path).redirectErrorStream(true).start()
    val out = String(p.getInputStream.readAllBytes())
    Option.when(p.waitFor() == 0)(out.linesIterator.map(_.trim).toSet)

  test("the spawn-symbol scan recognises the Xcode xcselect shim"):
    assume(isMac, "macOS only")
    assume(nmUndefined("/bin/ls").isDefined, "nm unavailable (Xcode Command Line Tools missing)")
    assert(nmUndefined("/usr/bin/git").get.exists(isSpawnSymbol), "git is an xcselect shim; the scan must flag it")

  test("no non-Unrestricted entry imports spawn/LaunchServices symbols without declaring spawns"):
    assume(isMac, "macOS only")
    assume(nmUndefined("/bin/ls").isDefined, "nm unavailable (Xcode Command Line Tools missing)")
    val problems =
      for
        e    <- Catalog.entries if !e.reqs(Unrestricted) && !spawnImportByJudgement.contains(e.name)
        path <- e.paths.filter(p => java.io.File(p).canExecute)
        syms <- nmUndefined(path).toList
        hits = syms.filter(isSpawnSymbol)
        if hits.nonEmpty && e.spawns.isEmpty
      yield s"${e.name} ($path): ${hits.toList.sorted.mkString(", ")}"
    assert(problems.isEmpty, problems.mkString("\n"))
