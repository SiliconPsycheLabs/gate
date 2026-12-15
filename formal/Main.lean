import Gate.Manager
import Lean.Data.Json
/-
The differential-testing executable: reads JSON lines of cases (a table, the company's answers, a sequence of
operations on one state), decides them with the model, prints one JSON line per case. The Python side
(`drt.py`) writes the cases, runs the engine on the same cases and compares.

Values arrive tagged, so that no JSON reader decides for us whether `1.0` is a float:
`["n"]`, `["b", true]`, `["i", "123"]`, `["f", "num", den, "repr"]`, `["s", "text"]`, `["a", [..]]`, `["o", [[k, v], ..]]`.
-/
open Lean (Json)
open Gate

partial def decodeV (j : Json) : Except String JVal := do
  let xs ← j.getArr?
  let tag ← (xs[0]?.getD Json.null).getStr?
  match tag with
  | "n" => pure .null
  | "b" => pure (.bool (← xs[1]!.getBool?))
  | "i" => match (← xs[1]!.getStr?).toInt? with
    | some i => pure (.int i)
    | none => throw "bad int"
  | "f" => match (← xs[1]!.getStr?).toInt? with
    | some n => pure (.float n (← xs[2]!.getNat?) (← xs[3]!.getStr?))
    | none => throw "bad float"
  | "s" => pure (.str (← xs[1]!.getStr?))
  | "a" => pure (.arr (← (← xs[1]!.getArr?).toList.mapM decodeV))
  | "o" => pure (.obj (← (← xs[1]!.getArr?).toList.mapM (fun p => do
      let kv ← p.getArr?
      pure ((← kv[0]!.getStr?), (← decodeV kv[1]!)))))
  | t => throw s!"bad tag {t}"

def strOrNull (s : Option String) : Json := match s with | some x => Json.str x | none => Json.null

def stateJ (s : MState) : Json :=
  let s := s.norm
  let srt := fun (d : List (String × String)) => d.mergeSort (fun a b => strLe a.1 b.1)
  Json.mkObj [
    ("one_shot", Json.arr (s.opened.map Json.str).toArray),
    ("openers", Json.arr ((srt s.openers).map (fun p => Json.arr #[Json.str p.1, Json.str p.2])).toArray),
    ("held", Json.arr ((srt s.held).map (fun p => Json.arr #[Json.str p.1, Json.str p.2])).toArray),
    ("closings", Json.arr (s.closings.map (fun c => Json.str (actionKey c.1 (.obj c.2)))).toArray)]

def outcomeS : Outcome → String
  | .pass => "pass" | .nopass => "nopass" | .ask => "ask"

def objOf : JVal → List (String × JVal)
  | .obj kvs => kvs
  | _ => []

structure Ctx where
  fold : Std.HashMap String String
  blank : Std.HashSet String
  iso : Std.HashMap String Int
  records : Std.HashMap String JVal          -- canon [kind, key] -> record
  noAnswer : Std.HashSet String
  lists : List (String × List String)        -- name -> canon of each element
  clock : Option String
  celOk : Std.HashSet String
  conds : Std.HashMap String CondRes       -- canon [tool, i, args] -> the engine's CEL answer
  patOk : Std.HashSet String
  strChk : Std.HashMap String String       -- canon [key, spec, value] -> the engine's reason tail ("" = passes)
  multOk : Std.HashSet String              -- canon [value, multiple] that the engine accepts
  exprs : Std.HashMap String Bool          -- canon [src, value] -> the engine's CEL answer on that value

def mkOracle (c : Ctx) : Oracle where
  fold s := c.fold.getD s s
  blank s := c.blank.contains s
  iso s := c.iso.get? s
  celOk e := c.celOk.contains e
  patternOk p := c.patOk.contains p
  strCheck k spec v := match c.strChk.get? (canon true (.arr [.str k, spec, .str v])) with
    | some "" => none
    | some tail => some tail
    | none => some "not in the oracle"
  multipleOf v m := c.multOk.contains (canon true (.arr [v, m]))
  expr src v := c.exprs.get? (canon true (.arr [.str src, v]))
  cond tool i args := (c.conds.get? (canon true (.arr [.str tool, .int i, args]))).getD (.unread "not in the oracle")
  record kind key :=
    let k := canon true (.arr [.str kind, key])
    if c.noAnswer.contains k then .noAnswer
    else match c.records.get? k with
      | some r => .found r
      | none => .absent
  listed name v := match (c.lists.find? (·.1 == name)) with
    | some (_, xs) => (canon true v) ∈ xs
    | none => false
  clock := c.clock.bind (fun s => c.iso.get? s)

def runCase (j : Json) : Except String Json := do
  let id ← j.getObjVal? "id"
  let table ← decodeV (← j.getObjVal? "table")
  let orc ← j.getObjVal? "oracle"
  let view ← j.getObjVal? "view"
  let mut fold : Std.HashMap String String := {}
  for p in (← (← orc.getObjVal? "fold").getArr?) do
    let kv ← p.getArr?
    fold := fold.insert (← kv[0]!.getStr?) (← kv[1]!.getStr?)
  let mut blank : Std.HashSet String := {}
  for s in (← (← orc.getObjVal? "blank").getArr?) do
    blank := blank.insert (← s.getStr?)
  let mut iso : Std.HashMap String Int := {}
  for p in (← (← orc.getObjVal? "iso").getArr?) do
    let kv ← p.getArr?
    iso := iso.insert (← kv[0]!.getStr?) (← kv[1]!.getInt?)
  let mut records : Std.HashMap String JVal := {}
  for p in (← (← view.getObjVal? "records").getArr?) do
    let kv ← p.getArr?
    let key ← decodeV kv[1]!
    records := records.insert (canon true (.arr [.str (← kv[0]!.getStr?), key])) (← decodeV kv[2]!)
  let mut noAns : Std.HashSet String := {}
  for p in (← (← view.getObjVal? "noanswer").getArr?) do
    let kv ← p.getArr?
    noAns := noAns.insert (canon true (.arr [.str (← kv[0]!.getStr?), (← decodeV kv[1]!)]))
  let mut lists : List (String × List String) := []
  for p in (← (← view.getObjVal? "lists").getArr?) do
    let kv ← p.getArr?
    let xs ← (← kv[1]!.getArr?).toList.mapM decodeV
    lists := lists ++ [((← kv[0]!.getStr?), xs.map (canon true))]
  let clock := match view.getObjVal? "clock" with
    | .ok (Json.str s) => some s
    | _ => none
  let mut celOk : Std.HashSet String := {}
  for e in ((orc.getObjVal? "cel_ok").toOption.bind (fun x => x.getArr?.toOption)).getD #[] do
    celOk := celOk.insert (← e.getStr?)
  let mut condMap : Std.HashMap String CondRes := {}
  for p in ((orc.getObjVal? "cond").toOption.bind (fun x => x.getArr?.toOption)).getD #[] do
    let kv ← p.getArr?
    let key := canon true (.arr [.str (← kv[0]!.getStr?), .int (← kv[1]!.getNat?), (← decodeV kv[2]!)])
    let res := match (kv[3]!.getStr?).toOption with
      | some "yes" => CondRes.yes
      | some "no" => CondRes.no
      | _ => CondRes.unread (((kv[4]?.getD Json.null).getStr?).toOption.getD "")
    condMap := condMap.insert key res
  let mut patOk : Std.HashSet String := {}
  for e in ((orc.getObjVal? "pattern_ok").toOption.bind (fun x => x.getArr?.toOption)).getD #[] do
    patOk := patOk.insert (← e.getStr?)
  let mut strChk : Std.HashMap String String := {}
  for p in ((orc.getObjVal? "str_check").toOption.bind (fun x => x.getArr?.toOption)).getD #[] do
    let kv ← p.getArr?
    strChk := strChk.insert (canon true (.arr [.str (← kv[0]!.getStr?), (← decodeV kv[1]!), .str (← kv[2]!.getStr?)]))
      (← kv[3]!.getStr?)
  let mut multOk : Std.HashSet String := {}
  for p in ((orc.getObjVal? "multiple_ok").toOption.bind (fun x => x.getArr?.toOption)).getD #[] do
    let kv ← p.getArr?
    multOk := multOk.insert (canon true (.arr [(← decodeV kv[0]!), (← decodeV kv[1]!)]))
  let mut exprs : Std.HashMap String Bool := {}
  for p in ((orc.getObjVal? "expr").toOption.bind (fun x => x.getArr?.toOption)).getD #[] do
    let kv ← p.getArr?
    exprs := exprs.insert (canon true (.arr [.str (← kv[0]!.getStr?), (← decodeV kv[1]!)])) (← kv[2]!.getBool?)
  let o := mkOracle { fold, blank, iso, records, noAnswer := noAns, lists, clock, celOk, conds := condMap,
                      patOk, strChk, multOk, exprs }
  let p := readTable o table
  let scope := match p with
    | .ok _ => "ok" | .notATable => "not_a_table" | .invalid => "invalid" | .outOfScope k => s!"out:{k}"
  let mut s : MState := {}
  let mut last : Option Record := none
  let mut steps : Array Json := #[]
  for op in (← (← j.getObjVal? "ops").getArr?) do
    let kind ← (← op.getObjVal? "op").getStr?
    match kind with
    | "decide" =>
      let tool ← (← op.getObjVal? "tool").getStr?
      let args := objOf (← decodeV (← op.getObjVal? "args"))
      let (r, s') := decide o p tool args s
      s := s'
      last := some r
      steps := steps.push (Json.mkObj [
        ("outcome", Json.str (outcomeS r.outcome)), ("reason", Json.str r.reason),
        ("opening", Json.bool r.opening), ("handoff", Json.bool r.handoff),
        ("approval", match r.approval with | some n => Json.num (n : Nat) | none => Json.null),
        ("asked", Json.str r.asked), ("opened_by", Json.str r.openedBy), ("state", stateJ s)])
    | "open" =>
      let tool ← (← op.getObjVal? "tool").getStr?
      let args := objOf (← decodeV (← op.getObjVal? "args"))
      let by_ := match op.getObjVal? "by" with | .ok (Json.str b) => some b | _ => none
      match openOnce o p tool args by_ s with
      | .ok (m, s') => s := s'; steps := steps.push (Json.mkObj [("msg", strOrNull m), ("state", stateJ s)])
      | .error e => steps := steps.push (Json.mkObj [("error", Json.str e)])
    | "close" =>
      let tool ← (← op.getObjVal? "tool").getStr?
      let fields ← decodeV (← op.getObjVal? "fields")
      match close p tool fields s with
      | .ok (m, s') => s := s'; steps := steps.push (Json.mkObj [("msg", strOrNull m), ("state", stateJ s)])
      | .error e => steps := steps.push (Json.mkObj [("error", Json.str e)])
    | "ran" | "release" =>
      match last with
      | none => steps := steps.push (Json.mkObj [("error", Json.str "no decision")])
      | some r =>
        match (if kind == "ran" then ran p r s else release p r s) with
        | .ok s' => s := s'; steps := steps.push (Json.mkObj [("state", stateJ s)])
        | .error e => steps := steps.push (Json.mkObj [("error", Json.str e)])
    | k => throw s!"bad op {k}"
  pure (Json.mkObj [("id", id), ("scope", Json.str scope), ("steps", Json.arr steps)])

partial def loop (stdin stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return
  if line.all Char.isWhitespace then loop stdin stdout
  else
    let out := match Json.parse line with
      | .ok j => match runCase j with
        | .ok r => r.compress
        | .error e => (Json.mkObj [("error", Json.str e)]).compress
      | .error e => (Json.mkObj [("error", Json.str s!"parse: {e}")]).compress
    stdout.putStrLn out
    stdout.flush
    loop stdin stdout

def main : IO Unit := do
  loop (← IO.getStdin) (← IO.getStdout)
