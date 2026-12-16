// e2e test script: does NOT compile.
//   zubr run oops.scala -- FILE
// error: cmd.rm requires FileWrite. Wrap the call: Caps.grant[FileWrite] { ... } ...
import zubr.*

@main def oops(file: String): Unit =
  Caps.grant[FileRead] { // forgot FileWrite
    cmd.rm(file)
  }
