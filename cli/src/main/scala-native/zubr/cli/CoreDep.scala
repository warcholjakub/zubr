package zubr.cli

import java.nio.file.{Files, Path}

/** How `zubr run` hands zubr-core to scala-cli. The native binary has no core jar of its own:
 *  - if core of this very version was published locally (`sbt core/publishLocal`), that jar, directly: with
 *    `--dep` coursier would ask Maven Central about a SNAPSHOT on every run before finding it (6 lines of noise);
 *  - otherwise core's coordinates, resolved by scala-cli (Maven).
 */
private[cli] object CoreDep:
  def scalaCliArgs: List[String] =
    val org = Main.props.getProperty("organization")
    val ver = Main.props.getProperty("version")
    val local = Path.of(System.getProperty("user.home"), ".ivy2", "local", org, "zubr-core_3", ver, "jars", "zubr-core_3.jar")
    if Files.isRegularFile(local) then List("--jar", local.toString)
    else List("--dep", s"$org::zubr-core:$ver")
