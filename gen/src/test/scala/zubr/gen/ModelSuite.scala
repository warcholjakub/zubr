package zubr.gen

import Req.*

class ModelSuite extends munit.FunSuite:
  test("Unrestricted absorbs every other requirement"):
    assertEquals(Req.normalize(Set(FileRead, NetAccess, Unrestricted)), Set(Unrestricted))

  test("no other implication: FileWrite does not absorb FileRead"):
    assertEquals(Req.normalize(Set(FileRead, FileWrite)), Set(FileRead, FileWrite))

  test("requirement names match the permission types in core"):
    assertEquals(Req.values.map(_.toString).toList,
      List("FileRead", "FileWrite", "NetAccess", "ProcessControl", "DesktopRead", "DesktopWrite", "Unrestricted"))

  test("every Req is a permission trait in core, and core has no permission Req lacks (drift check)"):
    val perm = classOf[zubr.Perm]
    for r <- Req.values do
      val c = Class.forName(s"zubr.$r")
      assert(perm.isAssignableFrom(c) && c != perm, s"zubr.$r is not a zubr.Perm")
    val dir = java.nio.file.Path.of(perm.getProtectionDomain.getCodeSource.getLocation.toURI).resolve("zubr")
    val coreClasses = java.nio.file.Files.list(dir).toArray.toList.map(_.toString)
      .filter(p => p.endsWith(".class") && !p.contains("$")).map(p => p.split('/').last.stripSuffix(".class"))
    val corePerms = coreClasses.filter(n => n != "Perm" && perm.isAssignableFrom(Class.forName(s"zubr.$n"))).toSet
    assertEquals(corePerms, Req.values.map(_.toString).toSet)

  test("parse accepts exact names only"):
    assertEquals(Req.parse("FileWrite"), Right(FileWrite))
    assert(Req.parse("filewrite").isLeft)
    assert(Req.parse("Spawn").isLeft)

  test("the network permission is NetAccess (Network clashes with tacit.library.Network); the old name says so"):
    assertEquals(Req.parse("NetAccess").map(_.toString), Right("NetAccess"))
    val e = Req.parse("Network")
    assert(e.left.exists(_.contains("renamed to NetAccess")), e)

  test("covers: Unrestricted covers anything, otherwise plain superset"):
    assert(Req.covers(Set(Unrestricted), Set(NetAccess, FileWrite)))
    assert(Req.covers(Set(FileRead, FileWrite), Set(FileWrite)))
    assert(!Req.covers(Set(FileWrite), Set(FileRead)))
