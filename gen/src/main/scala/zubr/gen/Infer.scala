package zubr.gen

import Req.*

/** The definition of one scanned executable:
 *  curated → format gate (anything but Mach-O ⇒ Unrestricted) → static analysis. Every step only adds.
 *
 *  @param tools      the import extractor, or why there is none (then every non-curated Mach-O falls back)
 *  @param useCatalog off only in tests that measure inference alone
 *  @param cache      reuse of earlier successful analyses
 */
final class Infer(tools: Either[String, Extractor], useCatalog: Boolean = true, cache: Option[DefCache] = None):
  def define(e: Exe): Definition =
    def fallback(why: String) = Definition(e, Set(Unrestricted), Origin.Fallback(why))
    Catalog.lookup(e).filter(_ => useCatalog) match
      case Some(c) => Definition(e, c.reqs, Origin.Curated(c.source), c.builder, c.spawns, c.probesExec)
      case None =>
        e.kind match
          case ExeKind.Script(i)     => fallback(s"script ($i): only as constrained as its interpreter")
          case ExeKind.Unreadable    => fallback("unreadable (cannot analyse)")
          case ExeKind.Unresolved(r) => fallback(r)
          case ExeKind.Other         => fallback("not a Mach-O executable or script")
          case ExeKind.MachO =>
            tools match
              case Left(why) => fallback(why)
              case Right(x) =>
                cache.flatMap(_.lookup(e.name, e.resolved)) match
                  case Some((reqs, evidence)) => Definition(e, reqs, Origin.Inferred(evidence))
                  case None =>
                    x.imports(e.resolved) match
                      case Left(err) => fallback(s"import analysis failed: $err")
                      case Right(imp) =>
                        val (reqs, evidence) = Rules.classify(e.name, e.resolved, imp)
                        cache.foreach(_.store(e.name, e.resolved, imp, reqs, evidence))
                        Definition(e, reqs, Origin.Inferred(evidence))
