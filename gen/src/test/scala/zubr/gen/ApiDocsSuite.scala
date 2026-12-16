package zubr.gen

import zubr.testkit.CompileHarness

/** The markdown catalogue an LLM agent reads (TACIT `show_interface`). */
class ApiDocsSuite extends munit.FunSuite:
  private lazy val md = ApiDocs.render(Sample.golden)

  test("groups commands by requirement set: none first, Unrestricted last"):
    val heads = md.linesIterator.filter(_.startsWith("### ")).toList
    assertEquals(heads, List("### No permissions needed", "### FileRead", "### FileRead & FileWrite",
      "### FileRead & FileWrite & NetAccess", "### FileWrite", "### Unrestricted"))

  test("explains how to get permissions, for scripts and agents, and the helper gotcha"):
    for s <- List("Caps.grant[", "Agent.requestPermissions[", "using Has[FileRead]", "not `using FileRead`") do
      assert(md.contains(s), s)

  test("builders are documented with an example; raw needs Unrestricted"):
    assert(md.contains("cmd.find(\".\").name(\"*.log\")"), md)
    assert(md.contains("cmd.find.raw"), md)

  test("sort, tar and zip builders are documented and not listed as Unrestricted commands"):
    val defs = List("sort", "tar", "zip").map(n =>
      Sample.d(n, s"/usr/bin/$n", Set(Req.Unrestricted), Origin.Curated("07"), builder = Some(n)))
    val doc = ApiDocs.render(defs)
    for s <- List("cmd.sort(\"a.txt\").numeric", "cmd.sort.raw", "cmd.tar.list(\"t.tgz\").run()", "cmd.tar.create(",
      "cmd.tar.extract(", "cmd.tar.raw", "cmd.zip(\"out.zip\", \"dir\").recursive", "cmd.zip.raw") do
      assert(doc.contains(s), s"missing $s in\n$doc")
    assert(!doc.contains("### Unrestricted"), doc)

  test("pagers (less, more): no builder, docs and the compile error point to cmd.cat (open point 1)"):
    val less = Exe("less", "/usr/bin/less", "/usr/bin/less", ExeKind.MachO)
    val d = Infer(Left("no tools in this test")).define(less)
    assert(d.reqs(Req.Unrestricted) && d.builder.isEmpty, d)
    val doc = ApiDocs.render(List(d))
    assert(doc.contains("`cmd.cat(file)`"), doc)
    assert(!ApiDocs.render(Sample.golden).contains("Pagers"), "hint only when a pager is on PATH")
    val src = Codegen.render(List(d)).toOption.get.source
    assert(src.contains("use cmd.cat (FileRead)"), src)

  test("lists every command once, with its call syntax"):
    for n <- List("cmd.rm", "cmd.curl", "cmd.echo", "cmd.git", "cmd.xz", "cmd.jq") do assert(md.contains(s"`$n`"), n)

  test("Unrestricted: catalogue and operator entries by name; inferred / unanalysable ones only counted (prompt size)"):
    val unseen = List(
      Sample.d("fooctl", "/opt/bin/fooctl", Set(Req.Unrestricted), Origin.Inferred(List("spawn: execve"))),
      Sample.d("c++", "/opt/bin/c++", Set(Req.Unrestricted), Origin.Inferred(List("spawn: execve"))),
      Sample.d("runme", "/opt/bin/runme", Set(Req.Unrestricted), Origin.Fallback("script")),
      Sample.d("mine", "/opt/bin/mine", Set(Req.Unrestricted), Origin.Override(Set(Req.FileRead), "o.json")))
    val doc = ApiDocs.render(Sample.golden ++ unseen)
    assert(doc.contains("`cmd.git`") && doc.contains("`cmd.mine`"), doc)
    for n <- List("cmd.fooctl", "cmd.`c++`", "cmd.runme") do assert(!doc.contains(n), s"$n listed in\n$doc")
    assert(doc.contains("3 more commands on PATH"), doc)
    assert(doc.contains("backticks") && doc.contains("cmd.wait_"), "the naming rule, so unlisted names can be written")
    assert(!md.contains("more commands on PATH"), "no such line when every Unrestricted command is listed")

  test("golden"):
    Golden.check("api-docs.md", md)
