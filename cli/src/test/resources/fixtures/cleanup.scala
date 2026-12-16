// e2e test script: delete the *.tmp files under a directory, nothing else.
//   zubr run cleanup.scala -- DIR
import zubr.*

@main def cleanup(dir: String): Unit =
  // find needs FileRead; .exec(cmd.rm) adds what cmd.rm needs (FileWrite). Without the grant this does not compile.
  val r = Caps.grant[FileRead & FileWrite] {
    cmd.find(dir).name("*.tmp").exec(cmd.rm).run()
  }
  System.err.print(r.stderr) // find's own messages (e.g. "No such file or directory"); the Result keeps them
  System.err.println(s"find exited with ${r.exitCode}")
  sys.exit(r.exitCode)
