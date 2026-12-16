package zubr.gen

/** Diagnostics: `sbt "gen/runMain zubr.gen.Debug scan [--list]"`. */
object Debug:
  def main(args: Array[String]): Unit = args.toList match
    case "scan" :: rest  => scan(rest.contains("--list"))
    case "infer" :: rest =>
      infer(rest.filterNot(_.startsWith("--")), rest.contains("--list"),
        rest.collectFirst { case s if s.startsWith("--cache=") => s.stripPrefix("--cache=") })
    case _ => System.err.println("usage: Debug scan [--list] | infer [names…] [--list] [--cache=FILE]"); sys.exit(2)

  private def infer(only: List[String], list: Boolean, cacheFile: Option[String]): Unit =
    val t0    = System.nanoTime()
    val cache = cacheFile.map(f => DefCache.open(java.nio.file.Path.of(f), DefCache.osBuild(), DefCache.developerDir()))
    val (defs, notes, pathNotes) = Pipeline.define(sys.env.getOrElse("PATH", ""), cache, n => only.isEmpty || only.contains(n))
    (notes ++ pathNotes).foreach(println)
    val ms = (System.nanoTime() - t0) / 1_000_000
    def origin(d: Definition) = d.origin.productPrefix
    println(s"defined ${defs.size} in $ms ms; Unrestricted ${defs.count(_.reqs(Req.Unrestricted))} " +
      f"(${100.0 * defs.count(_.reqs(Req.Unrestricted)) / defs.size.max(1)}%.0f%%)")
    def table(title: String, counts: Map[String, Int], top: Int = 25): Unit =
      println(s"$title:")
      counts.toList.sortBy(-_._2).take(top).foreach((k, n) => println(f"  $n%5d  $k"))
    table("origin", defs.groupMapReduce(origin)(_ => 1)(_ + _))
    table("requirement sets", defs.groupMapReduce(_.reqs.toList.sortBy(_.ordinal).mkString("+"))(_ => 1)(_ + _))
    table("fallback reasons (first 60 chars)", defs.map(_.origin).collect { case Origin.Fallback(w) => w.take(60) }
      .groupMapReduce(identity)(_ => 1)(_ + _))
    table("Unrestricted triggers among inferred (first 50 chars)", defs.filter(_.reqs(Req.Unrestricted)).map(_.origin).collect {
      case Origin.Inferred(ev) => ev.headOption.getOrElse("?")
        .stripPrefix("Unrestricted: ").split(", ").head.replaceAll(" \\(via .*", "").take(50)
    }.groupMapReduce(identity)(_ => 1)(_ + _), top = 30)
    if list then defs.foreach(d => println(s"${d.exe.name}\t${d.reqs.toList.sortBy(_.ordinal).mkString("+")}\t${d.origin}"))

  private def scan(list: Boolean): Unit =
    val path = sys.env.getOrElse("PATH", "")
    val t0   = System.nanoTime()
    val s    = PathScan.scan(path)
    val r    = Resolver()
    val exes = s.found.map(c => r.resolve(c.name, c.path))
    val ms   = (System.nanoTime() - t0) / 1_000_000

    def kindName(k: ExeKind) = k match
      case ExeKind.Script(_)     => "Script"
      case ExeKind.Unresolved(_) => "Unresolved"
      case other                 => other.toString
    def hopName(h: Hop) = h.productPrefix
    def table(title: String, counts: Map[String, Int]): Unit =
      println(s"$title:")
      counts.toList.sortBy(-_._2).foreach((k, n) => println(f"  $n%5d  $k"))

    println(s"entries: ${exes.size}   shadowed: ${s.shadowed.size}   skipped names: ${s.skippedNames.size}   ($ms ms)")
    s.rejectedDirs.foreach((d, why) => println(s"  rejected PATH entry '$d': $why"))
    s.skippedNames.foreach((n, why) => println(s"  skipped ${n.map(c => if c.isControl then '?' else c)}: $why"))
    table("kinds", exes.groupMapReduce(e => kindName(e.kind))(_ => 1)(_ + _))
    table("script interpreters (top 10)", exes.collect { case Exe(_, _, _, ExeKind.Script(i), _) => i }
      .groupMapReduce(identity)(_ => 1)(_ + _).toList.sortBy(-_._2).take(10).toMap)
    table("entries with a hop of kind", exes.flatMap(_.via.map(hopName).distinct).groupMapReduce(identity)(_ => 1)(_ + _))
    println("unresolved:")
    exes.collect { case e @ Exe(_, _, _, ExeKind.Unresolved(why), _) => s"  ${e.invoked}: $why" }.foreach(println)
    if list then exes.foreach(e => println(s"${e.name}\t${e.invoked}\t${e.resolved}\t${e.kind}\t${e.via.mkString(" > ")}"))
