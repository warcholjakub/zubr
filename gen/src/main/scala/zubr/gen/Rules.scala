package zubr.gen

import Req.*
import scala.collection.mutable.ListBuffer

/** What static analysis sees of one executable.
 *  @param direct       imported symbols of the executable itself (all slices), as dyld_info prints them
 *  @param closure      symbol → non-OS dylib it is imported by (transitive closure)
 *  @param dylibs       every dylib reached, OS ones included (OS ones are not descended into)
 *  @param entitlements code-signing entitlement keys
 *  @param unresolved   dylibs that could not be found or analysed (⇒ Unrestricted)
 */
final case class Imports(
    direct: Set[String],
    closure: Map[String, String],
    dylibs: Set[String],
    entitlements: Set[String],
    unresolved: List[String]
)

/** Rule tables: requirements from a binary's imports, layered; spawning and unmodelled OS frameworks mean
 *  Unrestricted. Every layer only ADDS requirements, so a symbol missing from a table is an under-approximation
 *  bug: these tables are security-relevant code.
 */
object Rules:
  /** Bump when any table changes: it is part of the cache key. */
  val version = 3 // 2: Network renamed to NetAccess; 3: more rules (cached defs must be re-inferred)

  // ---- NetAccess ----
  private val net = Set("socket", "connect", "connectx", "getaddrinfo", "gethostbyname", "gethostbyname2",
    "gethostbyaddr", "bind", "listen", "accept", "sendto", "recvfrom", "sendmsg", "res_query", "res_search",
    "res_9_query", "res_9_search", "dns_query", "curl_easy_perform", "curl_multi_perform", "SSL_connect",
    "BIO_new_connect", "SCNetworkReachabilityCreateWithName", "CFHostCreateWithName",
    "CFStreamCreatePairWithSocketToHost", "CFSocketCreate", "CFReadStreamCreateForHTTPRequest",
    "CFURLCreateDataAndPropertiesFromResource", "CFReadStreamCreateWithFTPURL")
  private val netPrefix = List("nw_connection", "nw_endpoint", "nw_listener", "nw_parameters", "CFHTTP", "CFNetwork",
    "uv_tcp", "uv_udp", "uv_getaddrinfo")
  private val netObjc = Set("NSURLSession", "NSURLConnection", "NSURLSessionConfiguration", "NSNetService", "NSStream",
    "NSURLDownload", "NSHost")
  private val netLibs = List("CFNetwork.framework", "Network.framework", "libcurl", "libssh2", "libnghttp2")

  // ---- FileWrite (strict mode: any open-family call counts) ----
  private val write = Set("unlink", "unlinkat", "remove", "rename", "renameat", "renamex_np", "renameatx_np", "mkdir",
    "mkdirat", "rmdir", "link", "linkat", "symlink", "symlinkat", "chmod", "fchmod", "fchmodat", "lchmod", "chown",
    "fchown", "lchown", "fchownat", "truncate", "ftruncate", "utimes", "futimes", "lutimes", "utimensat", "futimens",
    "utime", "setattrlist", "fsetattrlist", "setattrlistat", "setxattr", "fsetxattr", "removexattr", "fremovexattr",
    "copyfile", "fcopyfile", "clonefile", "clonefileat", "fclonefileat", "mkstemp", "mkstemps", "mkostemp",
    "mkostemps", "mkdtemp", "mkfifo", "mknod", "creat", "exchangedata", "chflags", "fchflags", "lchflags",
    "acl_set_file", "acl_set_fd", "acl_set_link_np", "mkpath_np", "mkdtempat_np", "pwrite", "sqlite3_open",
    "sqlite3_open_v2", "CFURLWriteDataAndPropertiesToResource", "CFWriteStreamCreateWithFile")
  private val ambiguousOpen = Set("open", "openat", "open_dprotected_np", "openx_np", "fopen", "freopen", "guarded_open_np")

  // ---- Foundation convenience APIs: the open()/connect() happens inside the framework, invisible here ----
  private val foundationWrite = Set("NSFileManager", "NSFileHandle", "NSUserDefaults", "NSData", "NSMutableData",
    "NSString", "NSMutableString", "NSDictionary", "NSMutableDictionary", "NSArray", "NSMutableArray",
    "NSAttributedString", "NSOutputStream", "NSKeyedArchiver", "NSXMLDocument", "NSPropertyListSerialization",
    "NSFileWrapper")
  private val foundationNet = Set("NSData", "NSMutableData", "NSString", "NSMutableString", "NSDictionary",
    "NSMutableDictionary", "NSArray", "NSMutableArray", "NSAttributedString", "NSInputStream", "NSXMLParser",
    "NSXMLDocument", "NSURL")
  private val swiftFoundation = "$s10Foundation" // Data(contentsOf:), String(contentsOf:), FileManager, … ⇒ W+N

  // ---- ProcessControl ----
  // + priority (renice) and SysV IPC control (ipcrm removes other processes' queues/semaphores/segments)
  private val kill = Set("kill", "killpg", "ptrace", "task_for_pid", "proc_terminate", "pid_suspend", "pid_resume",
    "setpriority", "msgctl", "semctl", "shmctl")

  // ---- Unrestricted: spawn ----
  private val spawn = Set("execve", "execv", "execvp", "execvP", "execl", "execlp", "execle", "exect", "fexecve",
    "posix_spawn", "posix_spawnp", "system", "popen", "fork", "vfork", "forkpty", "wordexp",
    "AuthorizationExecuteWithPrivileges", "SMJobSubmit", "SMJobBless", "uv_spawn", "LSOpenCFURLRef",
    "LSOpenFromURLSpec", "LSOpenURLsWithRole", "LSOpenApplication")
  private val spawnPrefix = List("LSOpen", "launch_", "xpc_create_from_plist", "xcselect_")
  private val spawnObjc = Set("NSTask", "NSWorkspace", "NSAppleScript", "NSUserScriptTask", "NSUserUnixTask",
    "NSUserAppleScriptTask", "NSUserAutomatorTask", "NSWorkspaceOpenConfiguration")

  // ---- Unrestricted: can't see ----
  private val interp = Set("Py_Initialize", "Py_InitializeEx", "Py_Main", "Py_BytesMain", "PyRun_SimpleString",
    "luaL_newstate", "luaL_loadfilex", "lua_newstate", "Tcl_CreateInterp", "perl_parse", "perl_construct",
    "ruby_init", "ruby_options", "JSGlobalContextCreate", "JSEvaluateScript", "OSAExecute", "OSACompileExecute",
    "uv_run", "rb_eval_string")
  private val interpSubstr = List("2v86Script", "2v87Isolate", "JSContextGroupCreate", "BunRuntime")
  private val interpObjc   = Set("JSContext", "OSAScript", "NSAppleScript")
  private val interpLibs = List("libpython", "Python.framework", "libperl", "libruby", "libluajit", "liblua",
    "JavaScriptCore.framework", "libnode", "libtcl", "OSAKit.framework")
  private val rawSys = Set("syscall", "__syscall")
  private val dyload = Set("dlopen", "NSAddImage", "NSCreateObjectFileImageFromFile", "CFBundleLoadExecutable",
    "CFBundleLoadExecutableAndReturnError")
  private val objcDyn = Set("NSClassFromString", "objc_getClass", "objc_lookUpClass", "NSSelectorFromString",
    "objc_getRequiredClass", "NSProtocolFromString")
  private val ipc = Set("xpc_connection_create", "xpc_connection_create_mach_service", "bootstrap_look_up",
    "CFMessagePortCreateRemote", "AESendMessage", "AECreateAppleEvent", "SMAppServiceRegister")
  private val ipcPrefix = List("xpc_connection_create", "xpc_pipe", "AESend", "bootstrap_look_up")
  private val ipcObjc   = Set("NSXPCConnection", "NSAppleEventDescriptor", "NSDistributedNotificationCenter")
  // Secrets / system state (⇒ Unrestricted) and desktop access/automation (not inferable).
  private val stateful = Set("SecItemCopyMatching", "SecItemAdd", "SecItemUpdate", "SecItemDelete",
    "SecKeychainItemCreateFromContent", "CFPreferencesSetValue", "CFPreferencesSetAppValue",
    "CFPreferencesSetMultiple", "CFPreferencesAppSynchronize", "CFPreferencesSynchronize",
    "SCPreferencesCommitChanges", "SCPreferencesApplyChanges", "SCPreferencesSetValue", "SCPreferencesLock",
    "SCDynamicStoreSetValue", "SCDynamicStoreSetMultiple", "IORegistryEntrySetCFProperty",
    "IORegistryEntrySetCFProperties", "IOServiceOpen", "AuthorizationCreate", "AuthorizationCopyRights",
    "CGEventPost", "CGEventPostToPid", "CGEventPostToPSN", "CGEventCreateKeyboardEvent", "CGEventCreateMouseEvent",
    "CGPostKeyboardEvent", "CGPostMouseEvent", "CGWarpMouseCursorPosition", "CGWindowListCreateImage",
    "CGDisplayCreateImage", "CGDisplayCreateImageForRect", "CGDisplayStreamCreate",
    // system-wide notifications other processes act on (notifyutil); HID properties (hidutil key remapping)
    "notify_post", "IOHIDEventSystemClientSetProperty", "IOHIDServiceClientSetProperty")
  private val statefulPrefix = List("SecKeychain", "SecTrustSettingsSet", "IOConnectCall", "DADiskMount",
    "DADiskUnmount", "DADiskEject", "DADiskRename", "DADiskClaim", "LSSetDefault", "LSRegister", "AXUIElement",
    "SMJob", "SMLoginItem")
  private val statefulObjc = Set("NSPasteboard", "NSPasteboardItem", "NSSound", "NSSpeechSynthesizer",
    "NSUserNotificationCenter", "NSAppleEventManager")

  private val netEnts = Set("com.apple.security.network.client", "com.apple.security.network.server")
  private val unrestrictedEnts = Set("com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-jit", "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.disable-executable-page-protection", "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.private.tcc.allow", "keychain-access-groups", "com.apple.security.automation.apple-events")

  /** OS frameworks whose API surface the tables above model. Any other framework ⇒ Unrestricted. */
  private val modelledFrameworks =
    Set("Foundation", "CoreFoundation", "Security", "SystemConfiguration", "IOKit", "CoreServices", "DiskArbitration")
  private val FrameworkRe = """^/System/Library/(Private)?Frameworks/([^/]+)\.framework/.*""".r

  /** Language interpreters / build tools that run user-supplied programs (08 `INTERP_NAMES`). */
  private val interpNames = ("^(sh|bash|zsh|dash|ksh|mksh|fish|tcsh|csh|perl[0-9.]*|python[0-9.]*|ruby|node|deno|bun|" +
    "lua(jit)?[0-9.]*|tclsh[0-9.]*|wish|osascript|awk|gawk|make|gmake|vim?|nvim|emacs|java|jshell|scala|sbt|php|" +
    "Rscript|R|swift)$").r

  private val Suffix = """\$(INODE64|UNIX2003|DARWIN_EXTSN|NOCANCEL|1050|LEGACY|10\d\d)+$""".r
  private val ObjcRe = """^_OBJC_(?:CLASS|METACLASS)_\$_(\w+)$""".r

  private def norm(sym: String): String =
    val s = Suffix.replaceFirstIn(sym.trim, "")
    if s.startsWith("_") then s.substring(1) else s

  private def base(p: String) = p.substring(p.lastIndexOf('/') + 1)

  /** Requirements plus evidence (shown in generated docs). */
  def classify(name: String, resolved: String, imp: Imports): (Set[Req], List[String]) =
    val hits = ListBuffer.empty[(Req, String)]
    def hit(r: Req, what: String) = hits += r -> what

    val symbols = imp.direct.toList.map(_ -> "") ++ imp.closure.toList.map((s, l) => s -> s" (via $l)")
    for (raw, where) <- symbols do
      raw match
        case ObjcRe(c) =>
          val w = s"$c$where"
          if netObjc(c) || foundationNet(c) then hit(NetAccess, w)
          if foundationWrite(c) then hit(FileWrite, w)
          if spawnObjc(c) then hit(Unrestricted, s"spawn: $w")
          if interpObjc(c) then hit(Unrestricted, s"interpreter: $w")
          if ipcObjc(c) then hit(Unrestricted, s"IPC: $w")
          if statefulObjc(c) then hit(Unrestricted, s"desktop/system API: $w")
        case _ =>
          val s = norm(raw)
          val w = s"$s$where"
          if s.startsWith(swiftFoundation) then
            hit(FileWrite, s"Swift Foundation$where"); hit(NetAccess, s"Swift Foundation$where")
          if net(s) || netPrefix.exists(s.startsWith) then hit(NetAccess, w)
          if write(s) || ambiguousOpen(s) then hit(FileWrite, w)
          if kill(s) then hit(ProcessControl, w)
          if spawn(s) || spawnPrefix.exists(s.startsWith) then hit(Unrestricted, s"spawn: $w")
          if interp(s) || interpSubstr.exists(raw.contains) then hit(Unrestricted, s"interpreter: $w")
          if rawSys(s) then hit(Unrestricted, s"raw syscall: $w")
          if dyload(s) then hit(Unrestricted, s"loads code: $w")
          if objcDyn(s) then hit(Unrestricted, s"dynamic ObjC: $w")
          if ipc(s) || ipcPrefix.exists(s.startsWith) then hit(Unrestricted, s"IPC: $w")
          if stateful(s) || statefulPrefix.exists(s.startsWith) then hit(Unrestricted, s"secrets/system/desktop API: $w")

    for l <- imp.dylibs do
      if netLibs.exists(l.contains) then hit(NetAccess, s"links ${base(l)}")
      if interpLibs.exists(l.contains) then hit(Unrestricted, s"interpreter library: ${base(l)}")
      l match
        case FrameworkRe(priv, fw) if priv != null => hit(Unrestricted, s"private framework $fw: APIs not modelled")
        case FrameworkRe(_, fw) if !modelledFrameworks(fw) && !netLibs.exists(l.contains) && !interpLibs.exists(l.contains) =>
          hit(Unrestricted, s"framework $fw: APIs not modelled")
        case _ => ()

    for e <- imp.entitlements do
      if netEnts(e) then hit(NetAccess, s"entitlement $e")
      if unrestrictedEnts(e) then hit(Unrestricted, s"entitlement $e")

    if imp.direct.size < 5 then hit(Unrestricted, s"only ${imp.direct.size} imports (static or loader: can't see)")
    for n <- List(name, base(resolved)).distinct if interpNames.matches(n) do hit(Unrestricted, s"interpreter name: $n")
    for u <- imp.unresolved do hit(Unrestricted, s"unresolved dylib: $u")

    val reqs = Req.normalize(hits.map(_._1).toSet + FileRead)
    val shown = if reqs(Unrestricted) then hits.filter(_._1 == Unrestricted) else hits
    val evidence = shown.groupMap(_._1)(_._2).toList.sortBy(_._1.ordinal)
      .map((r, ws) => s"$r: ${ws.distinct.sorted.take(5).mkString(", ")}${if ws.distinct.size > 5 then ", …" else ""}")
    (reqs, evidence)
