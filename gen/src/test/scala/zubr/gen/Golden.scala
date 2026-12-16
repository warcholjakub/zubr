package zubr.gen

import java.nio.file.{Files, Path}
import zubr.testkit.CompileHarness

/** Golden-file check: on mismatch (or a missing golden) writes the actual output to target/golden-actual/<name>
 *  for review. A golden is approved by a human reading that file and copying it to src/test/resources/golden/.
 */
object Golden:
  def check(name: String, actual: String)(using munit.Location): Unit =
    val expected = scala.util.Try(CompileHarness.resource(s"/golden/$name")).toOption
    if !expected.contains(actual) then
      val out = Path.of("target", "golden-actual", name).toAbsolutePath
      Files.createDirectories(out.getParent)
      Files.writeString(out, actual)
      expected match
        case None    => munit.Assertions.fail(s"missing golden $name; actual written to $out")
        case Some(e) => munit.Assertions.assertNoDiff(actual, e, s"golden $name differs; actual written to $out")
