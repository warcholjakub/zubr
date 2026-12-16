package zubr

import scala.quoted.*

/** Names of a permission type (for approval prompts and logs) and the compile-time gate on what may be granted:
 *  only the seven permission traits and their intersections. `Has` is covariant, so e.g. `Has[Nothing]` would act
 *  as `Has[Unrestricted]` while the approver is shown "Nothing".
 */
object PermNames:
  private val known: Map[String, String] =
    List("FileRead", "FileWrite", "NetAccess", "ProcessControl", "DesktopRead", "DesktopWrite", "Unrestricted")
      .map(n => s"zubr.$n" -> n).toMap

  /** Sorted, deduplicated names; a compile error if `P` is not a concrete permission (intersection). */
  inline def of[P <: Perm]: List[String] = ${ impl[P] }

  private def impl[P <: Perm: Type](using q: Quotes): Expr[List[String]] =
    import q.reflect.*
    val whole = TypeRepr.of[P]
    def strip(t: TypeRepr): TypeRepr = t.dealias match
      case AnnotatedType(u, _) => strip(u) // e.g. capture checking's @inferred on an inferred type argument
      case u                   => u
    val all = known.values.toList.sorted.mkString(", ")
    def go(t: TypeRepr): List[String] = strip(t) match
      case AndType(a, b) => go(a) ++ go(b)
      case tr: TypeRef if tr.typeSymbol.isClassDef && known.contains(tr.typeSymbol.fullName) =>
        List(known(tr.typeSymbol.fullName))
      case tr: TypeRef if tr.typeSymbol.fullName == "zubr.Perm" =>
        report.errorAndAbort(
          s"zubr: no specific permission given (got `Perm`, usually because the type argument was left out); " +
            s"write the permission explicitly, e.g. Agent.requestPermissions[FileRead](\"why\") { ... } or " +
            s"Caps.grant[FileRead & NetAccess] { ... }. One of: $all.")
      case other =>
        report.errorAndAbort(
          s"zubr: `${other.show}` (in `${strip(whole).show}`) is not a permission. Request or grant one of " +
            s"$all, or an intersection like FileRead & NetAccess. " +
            "A generic helper should take `using Has[P]` instead of requesting P itself.")
    Expr(go(whole).distinct.sorted)

/** Evidence that `P` passed the [[PermNames]] gate. Produced only by the inline given below, which runs the gate
 *  at the call site with the concrete `P`; the constructor is not accessible outside package zubr.
 */
final class ValidPerm[P <: Perm] @scala.annotation.publicInBinary private[zubr] (private[zubr] val names: List[String])

object ValidPerm:
  inline given check[P <: Perm]: ValidPerm[P] = new ValidPerm[P](PermNames.of[P])
