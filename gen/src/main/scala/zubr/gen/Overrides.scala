package zubr.gen

import java.nio.file.{Files, Path}
import scala.util.Try

/** Operator overrides, keyed by command name or absolute path (invoked or resolved; a path key wins):
 *  `{ "overrides": { "jq": ["FileRead"], "/opt/homebrew/bin/ffmpeg": ["FileRead", "FileWrite"] } }`. They may
 *  raise anything but lower only non-curated entries; anything that is not a pure raise counts as lowering.
 */
final case class Overrides(entries: Map[String, Set[Req]], file: String):
  def applyTo(defs: List[Definition]): Either[List[String], (List[Definition], List[String])] =
    val used   = scala.collection.mutable.Set.empty[String]
    val errors = List.newBuilder[String]
    val out = defs.map { d =>
      val pathKey = List(d.exe.invoked, d.exe.resolved).find(entries.contains)
      pathKey.orElse(Option.when(entries.contains(d.exe.name))(d.exe.name)) match
        case None => d
        case Some(k) =>
          used += k
          val next     = Req.normalize(entries(k))
          val lowering = !Req.covers(next, d.reqs)
          d.origin match
            case Origin.Curated(_) if lowering =>
              errors += s"override '$k' would lower curated '${d.exe.name}' (${show(d.reqs)}) to (${show(next)}); " +
                "curated entries can only be raised"
              d
            case _ => d.copy(reqs = next, origin = Origin.Override(d.reqs, file))
    }
    val errs = errors.result()
    if errs.nonEmpty then Left(errs)
    else Right((out, entries.keys.toList.filterNot(used).sorted.map(k => s"override '$k' matches no command on PATH")))

  private def show(rs: Set[Req]) = if rs.isEmpty then "none" else rs.toList.sortBy(_.ordinal).mkString(" & ")

object Overrides:
  def loadIfExists(p: Path): Either[String, Overrides] =
    if Files.exists(p) then load(p) else Right(Overrides(Map.empty, p.toString))

  def load(p: Path): Either[String, Overrides] =
    def err(msg: String) = Left(s"$p: $msg")
    Try(ujson.read(Files.readString(p))).toEither.left.map(e => s"$p: not valid JSON: ${e.getMessage}").flatMap { json =>
      json.objOpt.flatMap(_.get("overrides")).flatMap(_.objOpt) match
        case None => err("expected { \"overrides\": { \"<name or /path>\": [\"Permission\", …] } }")
        case Some(obj) =>
          val parsed = obj.toList.map { (k, v) =>
            if k.isEmpty then Left("empty key")
            else
              v.arrOpt match
                case None => Left(s"override '$k': expected a list of permissions")
                case Some(arr) =>
                  arr.toList.map(x => x.strOpt.toRight(s"override '$k': permissions must be strings").flatMap(s =>
                    Req.parse(s).left.map(e => s"override '$k': $e"))).partitionMap(identity) match
                    case (Nil, rs)  => Right(k -> rs.toSet)
                    case (es, _)    => Left(es.mkString("; "))
          }
          parsed.partitionMap(identity) match
            case (Nil, kvs) => Right(Overrides(kvs.toMap, p.toString))
            case (es, _)    => err(es.mkString("; "))
    }
