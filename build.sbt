ThisBuild / scalaVersion := "3.9.0"
ThisBuild / organization := "dev.zubr"
ThisBuild / version      := "0.1.0-SNAPSHOT"

val cc = "-language:experimental.captureChecking"

// Compiler that compiles AGENT code in capybaraclaw (keep in sync with its build). Compile-or-fail tests run on it by
// default: the library is built with 3.9.0 (nightly reads 3.9 TASTy), but safe-mode/cc verdicts must be the agent's.
// Run on the build compiler instead with: sbt -Dzubr.test.compiler=host test
val agentScalaVersion = "3.10.1-RC1-bin-20260930-0afa84a-NIGHTLY"
val AgentCompiler     = config("agentCompiler").hide
val AgentLibrary      = config("agentLibrary").hide

/** Forked tests with the agent compiler wired in and temp files kept under target/test-tmp (wiped per run). */
lazy val harnessTestSettings = Seq(
  Test / fork := true, // java.class.path must contain core's classes for the harness
  resolvers += "scala3-nightlies" at "https://repo.scala-lang.org/artifactory/maven-nightlies",
  libraryDependencies ++= Seq(
    "org.scalameta"  %% "munit"             % "1.2.2"                   % Test,
    "org.scala-lang" %% "scala3-compiler"   % scalaVersion.value        % Test,
    "org.scala-lang" %  "scala3-compiler_3" % agentScalaVersion         % AgentCompiler,
    "org.scala-lang" %  "scala3-library_3"  % agentScalaVersion         % AgentLibrary
  ),
  Test / javaOptions ++= {
    val upd = update.value
    def jars(c: Configuration) =
      Classpaths.managedJars(c, Set("jar"), upd).map(_.data.getAbsolutePath).mkString(java.io.File.pathSeparator)
    Seq(
      s"-Dzubr.agent.compiler.cp=${jars(AgentCompiler)}",
      s"-Dzubr.agent.library.cp=${jars(AgentLibrary)}",
      s"-Dzubr.agent.version=$agentScalaVersion",
      s"-Dzubr.test.compiler=${sys.props.getOrElse("zubr.test.compiler", "agent")}",
      s"-Djava.io.tmpdir=${(target.value / "test-tmp").getAbsolutePath}"
    )
  },
  Test / testOptions += Tests.Setup { () =>
    val tmp = target.value / "test-tmp"
    IO.delete(tmp)
    IO.createDirectory(tmp)
  }
)

lazy val core = project
  .in(file("core"))
  .configs(AgentCompiler, AgentLibrary)
  .settings(harnessTestSettings)
  .settings(
    name := "zubr-core",
    scalacOptions ++= Seq(cc, "-deprecation", "-feature"),
    // Test sources are written like a plain (non-cc) user; cc behaviour is tested via the harness.
    Test / scalacOptions -= cc
  )

lazy val gen = project
  .in(file("gen"))
  .dependsOn(core % "test->test")
  .configs(AgentCompiler, AgentLibrary)
  .settings(harnessTestSettings)
  .settings(
    name := "zubr-gen",
    scalacOptions ++= Seq("-deprecation", "-feature"),
    libraryDependencies += "com.lihaoyi" %% "ujson" % "4.1.0",
    Compile / unmanagedSourceDirectories += baseDirectory.value / "src/main/scala-jvm",
    genProps
  )

// zubr's version, for the TACIT plugin manifest: read by zubr.gen.PluginJar.
lazy val genProps = Compile / resourceGenerators += Def.task {
  val f = (Compile / resourceManaged).value / "zubr-gen.properties"
  IO.write(f, s"version=${version.value}\n")
  Seq(f)
}.taskValue

// Scala version scripts must be compiled with (the one core was built with), and core's coordinates for the native
// CLI, which has no core jar to hand to scala-cli: read by zubr.cli.Main / CoreDep.
lazy val cliProps = Compile / resourceGenerators += Def.task {
  val f = (Compile / resourceManaged).value / "zubr-cli.properties"
  IO.write(f, s"scalaVersion=${scalaVersion.value}\nversion=${version.value}\norganization=${organization.value}\n")
  Seq(f)
}.taskValue

lazy val cli = project
  .in(file("cli"))
  .dependsOn(core, gen)
  .settings(
    name := "zubr-cli",
    scalacOptions ++= Seq("-deprecation", "-feature"),
    libraryDependencies += "org.scalameta" %% "munit" % "1.2.2" % Test,
    Compile / unmanagedSourceDirectories += baseDirectory.value / "src/main/scala-jvm",
    cliProps,
    Test / fork := true,
    Test / javaOptions ++= Seq(
      s"-Dzubr.repo=${(ThisBuild / baseDirectory).value.getAbsolutePath}",
      s"-Djava.io.tmpdir=${(target.value / "test-tmp").getAbsolutePath}",
      // NativeSuite compares this binary (sbt cliNative/nativeLink) with the JVM CLI.
      s"-Dzubr.native.bin=${nativeBin.value.getAbsolutePath}"
    ),
    Test / testOptions += Tests.Setup { () =>
      val tmp = target.value / "test-tmp"
      IO.delete(tmp)
      IO.createDirectory(tmp)
    }
  )

// ---- native CLI: `sbt cliNative/nativeLink` → native/cli/target/scala-3.9.0/zubr -------------------------------
// The same sources as core/gen/cli, plus src/main/scala-native for what differs (sha256, how scripts get core).
// Not in root's aggregate: plain `sbt test` needs no clang. NativeSuite (in cli) checks the binary against the JVM CLI.
lazy val nativeBin = settingKey[File]("the linked native zubr binary")
ThisBuild / nativeBin := (cliNative / crossTarget).value / "zubr"

def nativeSources(module: String, platformSpecific: Boolean) = Compile / unmanagedSourceDirectories := {
  val m = (ThisBuild / baseDirectory).value / module / "src/main"
  Seq(m / "scala") ++ (if (platformSpecific) Seq(m / "scala-native") else Nil)
}

lazy val nativeCommon = Seq(publish / skip := true, nativeConfig ~= (_.withEmbedResources(true)))

lazy val coreNative = project
  .in(file("native/core"))
  .enablePlugins(ScalaNativePlugin)
  .settings(nativeCommon, nativeSources("core", false), scalacOptions ++= Seq(cc, "-deprecation", "-feature"))

lazy val genNative = project
  .in(file("native/gen"))
  .enablePlugins(ScalaNativePlugin)
  .settings(nativeCommon, nativeSources("gen", true), genProps,
    scalacOptions ++= Seq("-deprecation", "-feature"),
    libraryDependencies += "com.lihaoyi" %%% "ujson" % "4.1.0")

lazy val cliNative = project
  .in(file("native/cli"))
  .enablePlugins(ScalaNativePlugin)
  .dependsOn(coreNative, genNative)
  .settings(nativeCommon, nativeSources("cli", true), cliProps,
    scalacOptions ++= Seq("-deprecation", "-feature"),
    Compile / mainClass := Some("zubr.cli.Main"),
    nativeConfig ~= (_.withBaseName("zubr")))

lazy val root = project.in(file(".")).aggregate(core, gen, cli).settings(publish / skip := true)

// Link the native CLI, then compare it with the JVM one (plain `sbt test` skips NativeSuite when the binary is stale).
addCommandAlias("testNative", "; cliNative/nativeLink ; cli/testOnly zubr.cli.NativeSuite")
