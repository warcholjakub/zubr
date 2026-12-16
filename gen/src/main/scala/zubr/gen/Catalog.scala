package zubr.gen

import Req.*

/** A hand-written definition.
 *  @param paths   absolute paths this entry applies to (macOS system dirs). Homebrew/GNU tools with the same
 *                 name are different binaries and are NOT covered.
 *  @param anyPath match by name on any path — only for Unrestricted entries WITHOUT a builder (a builder
 *                 demands less than its binary), where it can't under-approximate. Tested.
 *  @param spawns  fixed binaries this command may exec; its reqs must cover theirs (tested).
 *  @param source  why the entry needs these permissions (shown in generated docs).
 *  @param probesExec it tests which files are executable (`access(X_OK)`), so the sandbox does not limit its exec
 */
final case class Curated(
    name: String,
    reqs: Set[Req],
    source: String,
    paths: List[String] = Nil,
    anyPath: Boolean = false,
    spawns: List[String] = Nil,
    builder: Option[String] = None,
    probesExec: Boolean = false
)

/** The curated catalog (macOS 26.6); CatalogSuite checks it against 97 hand-labelled commands: no
 *  under-approximation.
 */
object Catalog:
  private val sysDirs = List("/bin/", "/usr/bin/", "/usr/sbin/", "/sbin/")

  /** Entries for system binaries (exact system paths). */
  private def c(names: String*)(reqs: Req*)(source: String): List[Curated] =
    names.toList.map(n => Curated(n, reqs.toSet, source, paths = sysDirs.map(_ + n)))

  /** Unrestricted entries: match the name anywhere. */
  private def u(names: String*)(source: String): List[Curated] =
    names.toList.map(n => Curated(n, Set(Unrestricted), source, anyPath = true))

  private def withBuilder(name: String, source: String): Curated =
    Curated(name, Set(Unrestricted), source, paths = sysDirs.map(_ + name), builder = Some(name))

  val entries: List[Curated] = List(
    // stdin/args or system info only
    c("echo", "printf", "basename", "dirname", "true", "false", "seq", "yes", "tr", "expr")()("pledge stdio"),
    c("uname", "sw_vers", "whoami", "id", "hostname")()("setting the hostname is root-only"),
    c("date")(FileRead)("`-r filename` prints its mtime (man date); setting is root-only"),
    // read-only
    c("ls")(FileRead)("pledge rpath getpw; its `kill` import is a false positive"),
    c("cat")(FileRead)("pledge rpath (connects to UNIX sockets given as files: man cat)"),
    c("head", "tail")(FileRead)("pledge rpath"),
    c("wc", "cut", "comm", "cmp", "paste", "fold", "column", "rev", "nl")(FileRead)("pledge rpath"),
    c("pr")(FileRead)("BSD pr: reads files, writes stdout; spawn target of diff -l"),
    c("grep")(FileRead)("decompression in-process"),
    c("stat", "du", "df", "pwd", "readlink", "realpath")(FileRead)("pledge rpath"),
    // access(X_OK) says "no" under the exec limit: `which ls` found nothing
    c("which")(FileRead)("pledge rpath; asks access(X_OK)").map(_.copy(probesExec = true)),
    c("test", "[")(FileRead)("file tests (-e, -d, -x: access(X_OK)); were inferred FileRead").map(_.copy(probesExec = true)),
    c("mdfind", "mdls")(FileRead)("Spotlight metadata for the whole disk"),
    c("jq")(FileRead)("--rawfile/--slurpfile read files"),
    c("hexdump", "od")(FileRead)("pledge rpath"),
    u("strings")("on macOS 26.6 /usr/bin/strings is the Xcode xcselect shim (_xcselect_invoke_xcrun, same inode as git/nm): runs whatever xcode-select points to (verified)"),
    // read + write
    c("uniq")(FileRead, FileWrite)("`uniq in out` writes"),
    c("base64", "xxd")(FileRead, FileWrite)("base64 -o, xxd outfile"),
    c("sed")(FileRead, FileWrite)("-i and the `w file` command write files"),
    c("cp")(FileRead, FileWrite)("pledge rpath wpath cpath fattr"),
    c("dd")(FileRead, FileWrite)("any path incl. devices"),
    c("ditto", "plutil")(FileRead, FileWrite)("copy / convert in place"),
    c("gzip", "gunzip", "zcat", "bzip2", "compress", "uncompress")(FileRead, FileWrite)(
      "replaces the input file; bzip2/compress/uncompress same shape, spawn targets of `file -z`"),
    c("unzip")(FileRead, FileWrite)("reads the archive, writes the extracted files"),
    // fixed spawn targets
    List(
      Curated("mv", Set(FileRead, FileWrite), "execl /bin/cp, /bin/rm across filesystems (strings/nm, macOS 26.6)",
        paths = sysDirs.map(_ + "mv"), spawns = List("/bin/cp", "/bin/rm")),
      Curated("diff", Set(FileRead), "`-l` execl /usr/bin/pr (strings/nm, macOS 26.6)",
        paths = sysDirs.map(_ + "diff"), spawns = List("/usr/bin/pr")),
      Curated("file", Set(FileRead, FileWrite),
        "-C writes .mgc; -z execvp's gzip/bzip2/compress/uncompress (+lzip/zstd, absent) BY NAME — resolved via Exec's scrubbed PATH=/usr/bin:/bin",
        paths = sysDirs.map(_ + "file"),
        spawns = List("/usr/bin/gzip", "/usr/bin/bzip2", "/usr/bin/compress", "/usr/bin/uncompress"))
    ),
    // write
    c("rm")(FileWrite)("traversal listing not counted as read (judgement)"),
    c("mkdir", "rmdir", "mktemp", "tee")(FileWrite)("creates or removes paths; tee writes files"),
    c("touch", "ln", "split", "truncate")(FileRead, FileWrite)("touch -r / ln stat / split input / truncate -r read"),
    c("chmod", "chown", "chgrp", "chflags")(FileWrite)("changes attributes"),
    c("xattr")(FileRead, FileWrite)("-p prints attributes"),
    // network
    c("curl")(NetAccess, FileRead, FileWrite)("-o/-O/-D/-c write; file://, -T, @file, -K read"),
    c("nc")(NetAccess, FileWrite)("-U socket paths; no -e on macOS"),
    c("dig", "host", "nslookup")(NetAccess, FileRead)("FileRead for batch/config files (dig -f)"),
    // processes
    c("ps", "top")(ProcessControl)("process inspection"),
    c("pgrep")(ProcessControl, FileRead)("`-F pidfile` reads a file (man pgrep)"),
    c("lsof")(ProcessControl, FileRead)("process inspection; lists open files"),
    c("kill", "killall")(ProcessControl)("pledge proc"),
    c("pkill")(ProcessControl, FileRead)("`-F pidfile` reads a file (man pkill)"),
    // desktop, split into read / write
    c("pbcopy")(DesktopWrite)("writes the pasteboard"),
    c("pbpaste")(DesktopRead)("reads the pasteboard"),
    c("say")(DesktopWrite, FileRead, FileWrite, NetAccess)(
      "audio; -f reads, -o writes; `-n name:port` network-send (man say)"),
    u("afplay")("`--leaks` runs /bin/sh -c 'leaks … | tee …' (imports _posix_spawn; verified)"),
    u("screencapture")("-P/-M/-B open apps via LaunchServices (_LSOpenFromURLSpec), -c clipboard, -g mic"),
    // Typed builders: whole program is Unrestricted, builder steps demand less.
    List(
      withBuilder("find", "-exec/-ok ⇒ U; builder: run R, .delete +W, .exec(c) +c"),
      withBuilder("sort", "--compress-program ⇒ U; builder never emits it"),
      withBuilder("tar", "--use-compress-program ⇒ U; builder never emits it"),
      withBuilder("zip", "-TT/--unzip-command ⇒ U; builder never emits them")
    ),
    // Unrestricted until probed: they may need less
    u("patch")("runs /bin/ed and calls system()/popen() ⇒ /bin/sh (nm, macOS 26.6)"),
    u("openssl")("-engine loads arbitrary code"),
    // genuinely Unrestricted
    u("xargs", "env")("run arbitrary commands"),
    u("nohup", "nice", "time", "caffeinate", "script", "lockf", "stdbuf")("run arbitrary commands"),
    u("awk")("system(), pipes; no -safe on macOS"),
    u("less", "more")("!, v, |, LESSOPEN; to read a file use cmd.cat (FileRead)"),
    u("man")("pager/formatter, MANPAGER"),
    u("vim", "vi", "nano", "emacs")(":! and plugins"),
    u("sqlite3")(".shell, .system, load_extension"),
    u("make")("recipes run sh"),
    u("git", "gh")("aliases, hooks, core.* exec settings"),
    u("ssh")("ProxyCommand/LocalCommand"),
    u("scp", "sftp", "rsync")("spawn ssh, -e/--rsync-path"),
    u("sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish")("shells"),
    u("python3", "perl", "ruby", "node", "java", "scala-cli", "sbt", "swift", "scala", "luajit")("interpreters"),
    u("osascript")("do shell script, Apple Events"),
    u("open")("LaunchServices"),
    u("sudo", "doas", "su", "login")("privilege escalation"),
    u("launchctl", "crontab", "at", "batch", "atrm")("schedule/launch jobs (batch: at's other name)"),
    u("security", "defaults", "networksetup", "pmset", "scutil")("secrets / system config"),
    u("brew", "npm", "pip3", "docker", "tmux", "screen")("install scripts / daemons spawn shells")
  ).flatten

  def byName(name: String): Option[Curated] = entries.find(_.name == name)

  /** Catalog entry for a scanned executable.
   *  - Unrestricted entries (no builder) match by name anywhere: raising requirements can't under-approximate.
   *  - Everything else must be the reviewed system binary: invoked from a declared system path, resolving inside
   *    the (SIP-protected) system dirs, Mach-O, and reached through symlinks only. A user symlink/shim, a
   *    same-named tool elsewhere, a script, or an xcrun shim / trampoline / wrapper hop falls through to inference.
   */
  def lookup(e: Exe): Option[Curated] =
    byName(e.name).filter { c =>
      c.anyPath ||
        (c.paths.contains(e.invoked) && sysDirs.exists(e.resolved.startsWith) && e.kind == ExeKind.MachO &&
          e.via.forall(_.isInstanceOf[Hop.Symlink]))
    }
