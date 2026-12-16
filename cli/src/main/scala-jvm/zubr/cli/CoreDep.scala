package zubr.cli

import java.nio.file.Path

/** How `zubr run` hands zubr-core to scala-cli. JVM: the very classes this CLI runs with (jar or directory), so the
 *  generated code always matches. The native binary has no core jar: it names core's coordinates (scala-native/).
 */
private[cli] object CoreDep:
  def scalaCliArgs: List[String] =
    List("--jar", Path.of(classOf[zubr.Has[?]].getProtectionDomain.getCodeSource.getLocation.toURI).toString)
