import Gate.Json
/-
The table of the gate version 4, as `problems` (gate_table/v4/engine.py) reads it, for the modelled subset.
A table is read from its JSON: it validates whole into a typed `Table`, or it is refused
(`invalid`), or it carries a key outside the modelled subset (`outOfScope`, never decided by the model).
-/
namespace Gate

inductive Word where
  | allow | deny | ask
  deriving DecidableEq, Repr, Inhabited

inductive Op where
  | equals | startsWith | endsWith | contains | wildcard | isIn
  deriving DecidableEq, Repr, Inhabited

inductive Operand where
  | text (s : String)
  | lit (v : JVal)          -- a number, true, false or null (equals, in)
  | set (name : String)
  | list (name : String)    -- one of the company's lists
  deriving Inhabited, Repr

inductive Matcher where
  | text (op : Op) (operands : List Operand)
  | min (n : Int × Nat)
  | max (n : Int × Nat)
  | expr (src : String)     -- CEL: opaque
  deriving Inhabited, Repr

structure Line where
  word : Word
  matcher : Matcher
  exact : Option Bool       -- the line's `case`: some true = "exact"
  els : Option String
  deriving Inhabited, Repr

inductive ListMode where
  | no | yes | only
  deriving DecidableEq, Repr, Inhabited

inductive Way where
  | rules | any | fields | oneOf
  deriving DecidableEq, Repr, Inhabited

/-- The format checks of a field (`_check`), in the engine's order. -/
structure Checks where
  types : Option (List String) := none
  minLength : Option Nat := none
  maxLength : Option Nat := none
  strOpaque : List (String × JVal) := []   -- pattern, as_integer, format, as_number: opaque, in this order
  strOnly : Bool := false                  -- any of min_length, max_length, pattern, as_integer, format, as_number
  minKeys : Option Nat := none
  maxKeys : Option Nat := none
  multipleOf : Option JVal := none         -- opaque
  minimum : Option (Int × Nat) := none
  maximum : Option (Int × Nat) := none
  exMin : Option (Int × Nat) := none
  exMax : Option (Int × Nat) := none
  deriving Inhabited, Repr

def Checks.anyBound (c : Checks) : Bool :=
  c.minimum.isSome || c.maximum.isSome || c.exMin.isSome || c.exMax.isSome

/-- A field spec. Exactly one way: `rules`, `any`, `fields` (with `other` for keys not listed), `one_of`. -/
inductive Field where
  | mk (way : Way) (rules : List Line) (fs : List (String × Field)) (other : Option Field) (shapes : List Field)
       (required : Bool) (exact : Option Bool) (els : Option String) (list : ListMode)
       (minItems maxItems : Option Nat) (unique : Bool) (checks : Checks) (present : Option (List (List String)))
  deriving Inhabited, Repr

namespace Field
def way : Field → Way | mk w .. => w
def rules : Field → List Line | mk _ r .. => r
def fs : Field → List (String × Field) | mk _ _ f .. => f
def other : Field → Option Field | mk _ _ _ o .. => o
def shapes : Field → List Field | mk _ _ _ _ s .. => s
def required : Field → Bool | mk _ _ _ _ _ r .. => r
def exact : Field → Option Bool | mk _ _ _ _ _ _ e .. => e
def els : Field → Option String | mk _ _ _ _ _ _ _ e .. => e
def list : Field → ListMode | mk _ _ _ _ _ _ _ _ l .. => l
def minItems : Field → Option Nat | mk _ _ _ _ _ _ _ _ _ m .. => m
def maxItems : Field → Option Nat | mk _ _ _ _ _ _ _ _ _ _ m .. => m
def unique : Field → Bool | mk _ _ _ _ _ _ _ _ _ _ _ u .. => u
def checks : Field → Checks | mk _ _ _ _ _ _ _ _ _ _ _ _ c _ => c
def present : Field → Option (List (List String)) | mk _ _ _ _ _ _ _ _ _ _ _ _ _ p => p
end Field

structure Req where
  record : String
  key : String
  check : Option (String × List Line)     -- the record's field and its lines; none: the record must exist
  exact : Option Bool
  els : Option String
  deriving Inhabited, Repr

structure Cond where
  expr : String
  els : String
  ask : Bool
  deriving Inhabited, Repr

structure Tool where
  fields : List (String × Field)
  present : Option (List (List String))
  requires : List Req
  conditions : List Cond
  ask : Option String
  closed : Option String
  handoff : Option String
  openedBy : Option (List String)
  deriving Inhabited, Repr

structure Approval where
  tool : String
  fields : List (String × JVal)
  untilT : Option Int
  deriving Inhabited, Repr

structure Table where
  exact : Bool
  sets : List (String × List String)
  every : List Line
  tools : List (String × Tool)
  approvals : List Approval
  deriving Inhabited, Repr

def Table.tool? (t : Table) (name : String) : Option Tool :=
  (t.tools.find? (fun p => p.1 == name)).map (·.2)

/-- What the model does not compute itself: deterministic answers from outside, with the properties proven around
them. In the engine: Python `str.casefold`, `str.strip`, `_iso_time`, the CEL compiler and evaluator (`celpy`), `re`,
the format checks, and the company's system (records, lists, clock). -/
inductive RecRes where
  | found (v : JVal)
  | absent
  | noAnswer
  deriving Inhabited, Repr

inductive CondRes where
  | yes
  | no
  | unread (note : String)
  deriving Inhabited, Repr

structure Oracle where
  fold : String → String
  blank : String → Bool                       -- `s.strip() == ""`
  iso : String → Option Int                   -- `_iso_time`, as microseconds since the epoch
  celOk : String → Bool
  patternOk : String → Bool
  strCheck : String → JVal → String → Option String   -- an opaque text check: the reason's tail when it fails
  multipleOf : JVal → JVal → Bool
  expr : String → JVal → Option Bool          -- an `expr` line on a value; none: it cannot be read
  cond : String → Nat → JVal → CondRes        -- a tool's condition i on the action's arguments
  record : String → JVal → RecRes
  listed : String → JVal → Bool
  clock : Option Int

inductive Parsed where
  | ok (t : Table)
  | notATable          -- not an object with "gate": 4
  | invalid            -- `problems` finds something (or raises): refused whole
  | outOfScope (what : String)

/-! ### Reading a table: `problems` for the modelled subset -/

section parse
open JVal

abbrev P := Except Unit   -- error: the table has a problem

def fail {α} : P α := .error ()
def need (b : Bool) : P Unit := if b then pure () else fail

def isNonBlank (o : Oracle) : JVal → Bool
  | .str s => !o.blank s
  | _ => false

def wholeNat : JVal → Option Nat
  | .int i => if i ≥ 0 then some i.toNat else none
  | _ => none

def minutes : JVal → Bool
  | .int i => i > 0
  | _ => false

def caseOf (v : JVal) : Option Bool :=
  match v with
  | .str "fold" => some false
  | .str "exact" => some true
  | _ => none

/-- `x.get("case", "fold") in ("fold", "exact")`: none when absent, an error when written wrong. -/
def readCase (x : JVal) : P (Option Bool) :=
  match x.get? "case" with
  | none => pure none
  | some c => match caseOf c with
    | some e => pure (some e)
    | none => fail

def readElse (o : Oracle) (x : JVal) : P (Option String) :=
  match x.get? "else" with
  | none => pure none
  | some v => if isNonBlank o v then (match v with | .str s => pure (some s) | _ => fail) else fail

def strList : JVal → Option (List String)
  | .arr xs => xs.mapM (fun x => match x with | .str s => some s | _ => none)
  | _ => none

def readOperand (sets : List (String × List String)) (op : Op) (v : JVal) : P Operand :=
  match v with
  | .str s => pure (.text s)
  | .obj [("set", .str n)] => if (sets.find? (·.1 == n)).isSome then pure (.set n) else fail
  | .obj [("list", .str n)] => if !n.isEmpty && (op == .equals || op == .isIn) then pure (.list n) else fail
  | .bool _ | .int _ | .float .. | .null => if op == .equals || op == .isIn then pure (.lit v) else fail
  | _ => fail

def opOf : String → Option Op
  | "equals" => some .equals | "starts_with" => some .startsWith | "ends_with" => some .endsWith
  | "contains" => some .contains | "wildcard" => some .wildcard | "in" => some .isIn
  | _ => none

def wordOf : String → Option Word
  | "allow" => some .allow | "deny" => some .deny | "ask" => some .ask | _ => none

/-- `WATCH_NAME.match`: `^[a-z][a-z0-9_]{0,39}$`, where Python's `$` also matches before one final newline. -/
def watchName (s : String) : Bool :=
  let core (cs : List Char) : Bool := match cs with
    | c :: rest => ('a' ≤ c && c ≤ 'z') && rest.length ≤ 39 &&
        rest.all (fun d => ('a' ≤ d && d ≤ 'z') || ('0' ≤ d && d ≤ '9') || d == '_')
    | [] => false
  let cs := s.toList
  core cs || (cs.getLast? == some '\n' && core cs.dropLast)

/-- `_watch_names`: a non-empty list of the table's watched categories. -/
def watchNames (cats : List String) : JVal → Bool
  | .arr xs => !xs.isEmpty && xs.all (fun x => match x with | .str n => n ∈ cats | _ => false)
  | _ => false

/-- `_line`. -/
def readLine (o : Oracle) (sets : List (String × List String)) (cats : List String) (line : JVal) : P Line := do
  let .obj kvs := line | fail
  let words := kvs.filterMap (fun p => (wordOf p.1).map (fun w => (w, p.2)))
  let [(w, m)] := words | fail
  need (kvs.all (fun p => p.1 ∈ ["allow", "deny", "ask", "case", "else", "watch"]))
  match line.get? "watch" with
  | none => pure ()
  | some w => need (watchNames cats w)
  let exact ← readCase line
  let els ← readElse o line
  let .obj [(opName, val)] := m | fail
  let matcher ← match opName with
    | "min" | "max" =>
      match val.num? with
      | some n => pure (if opName == "min" then Matcher.min n else Matcher.max n)
      | none => fail
    | "expr" =>
      match val with
      | .str s => if o.celOk s then pure (Matcher.expr s) else fail
      | _ => fail
    | name =>
      match opOf name with
      | none => fail
      | some op => do
        let vals := match val with | .arr xs => xs | v => [v]
        need (!vals.isEmpty)
        let ops ← vals.mapM (readOperand sets op)
        pure (Matcher.text op ops)
  pure { word := w, matcher, exact, els }

def readLines (o : Oracle) (sets : List (String × List String)) (cats : List String) (x : JVal) : P (List Line) :=
  match x with
  | .arr xs => if xs.isEmpty then fail else xs.mapM (readLine o sets cats)
  | _ => fail

def typeNames : List String := ["string", "number", "integer", "boolean", "null", "object"]

def fieldKeys : List String :=
  ["rules", "any", "fields", "one_of", "other_keys", "required", "case", "about", "else",
   "type", "min_length", "max_length", "pattern", "as_integer", "format", "list", "present_one_of",
   "minimum", "maximum", "exclusive_minimum", "exclusive_maximum", "min_items", "max_items", "unique_items",
   "as_number", "min_keys", "max_keys", "multiple_of"]

def formats : List String := ["date", "date-time", "email", "uuid", "iban", "bic", "currency", "country", "sepa-text"]

/-- `present_one_of`: a non-empty list of non-empty groups of names; null means none. -/
def readGroups (x : JVal) (fieldNames : List String) : P (Option (List (List String))) :=
  match x.get? "present_one_of" with
  | none | some .null => pure none
  | some (.arr gs) => do
    need (!gs.isEmpty)
    let groups ← gs.mapM (fun g => match strList g with
      | some ns => if ns.isEmpty then fail else pure ns
      | none => fail)
    need (groups.all (fun g => g.all (fun n => ((n.splitOn ".").headD "") ∈ fieldNames)))
    pure (some groups)
  | some _ => fail

def optNat (x : JVal) (k : String) : P (Option Nat) :=
  match x.get? k with
  | none => pure none
  | some v => match wholeNat v with | some n => pure (some n) | none => fail

def optNum (x : JVal) (k : String) : P (Option (Int × Nat)) :=
  match x.get? k with
  | none => pure none
  | some v => match v.num? with | some n => pure (some n) | none => fail

def numDict (allowed : List String) : JVal → Bool
  | .obj kvs => kvs.all (fun p => p.1 ∈ allowed && p.2.isNum)
  | _ => false

def intDict (allowed : List String) : JVal → Bool
  | .obj kvs => kvs.all (fun p => p.1 ∈ allowed && match p.2 with | .int _ => true | _ => false)
  | _ => false

/-- `_checks`. -/
def readChecks (o : Oracle) (x : JVal) : P Checks := do
  let types ← match x.get? "type" with
    | none => pure none
    | some (.str t) => if t ∈ typeNames then pure (some [t]) else fail
    | some (.arr ts) => do
      let names ← ts.mapM (fun t => match t with | .str s => if s ∈ typeNames then pure s else fail | _ => fail)
      if names.isEmpty then fail else pure (some names)
    | some _ => fail                                  -- "type": null is refused (4.21.0)
  let minLength ← optNat x "min_length"
  let maxLength ← optNat x "max_length"
  let pat ← match x.get? "pattern" with
    | none => pure []
    | some (.str p) => if o.patternOk p then pure [("pattern", JVal.str p)] else fail
    | some _ => fail
  let asInt ← match x.get? "as_integer" with
    | none => pure []
    | some a => if intDict ["min", "max"] a then pure [("as_integer", a)] else fail
  let fmt ← match x.get? "format" with
    | none => pure []
    | some (.str f) => if f ∈ formats then pure [("format", JVal.str f)] else fail
    | some _ => fail
  let asNum ← match x.get? "as_number" with
    | none => pure []
    | some a => if numDict ["min", "max", "exclusive_min", "exclusive_max"] a then pure [("as_number", a)] else fail
  let multipleOf ← match x.get? "multiple_of" with
    | none => pure none
    | some v => match v.num? with
      | some n => if numLt (0, 0) n then pure (some v) else fail
      | none => fail
  let minimum ← optNum x "minimum"
  let maximum ← optNum x "maximum"
  let exMin ← optNum x "exclusive_minimum"
  let exMax ← optNum x "exclusive_maximum"
  let minKeys ← optNat x "min_keys"
  let maxKeys ← optNat x "max_keys"
  need ((minKeys.isNone && maxKeys.isNone) || x.has "fields")
  let strOnly := ["min_length", "max_length", "pattern", "as_integer", "format", "as_number"].any x.has
  pure { types, minLength, maxLength, strOpaque := pat ++ asInt ++ fmt ++ asNum, strOnly, minKeys, maxKeys,
         multipleOf, minimum, maximum, exMin, exMax }

/-- `_fields` for one field spec, with its nested specs. -/
partial def readField (o : Oracle) (sets : List (String × List String)) (cats : List String) (x : JVal) : P Field := do
  let .obj kvs := x | fail
  need (kvs.all (fun p => p.1 ∈ fieldKeys))
  let exact ← readCase x
  let required ← match x.get? "required" with
    | none => pure false
    | some (.bool b) => pure b
    | some _ => fail
  let els ← readElse o x
  let checks ← readChecks o x
  let list ← match x.get? "list" with             -- true, false or "only", exactly (4.21.0)
    | none => pure ListMode.no
    | some (.bool true) => pure .yes
    | some (.bool false) => pure .no
    | some (.str "only") => pure .only
    | some _ => fail
  let minItems ← optNat x "min_items"
  let maxItems ← optNat x "max_items"
  let unique ← match x.get? "unique_items" with
    | none => pure false
    | some (.bool b) => pure b
    | some _ => fail
  let ways := ["rules", "any", "fields", "one_of"].filter x.has
  let [w] := ways | fail
  let way : Way := if w == "rules" then .rules else if w == "any" then .any else if w == "fields" then .fields else .oneOf
  need (!x.has "other_keys" || x.has "fields")
  need (!x.has "present_one_of" || x.has "fields")
  let rules ← if way == .rules then readLines o sets cats ((x.get? "rules").getD .null) else pure []
  if way == .any then need (match x.get? "any" with | some (.bool true) => true | _ => false)
  let fs ← if way == .fields then
      match x.get? "fields" with
      | some (.obj fkvs) => fkvs.mapM (fun p => do pure (p.1, ← readField o sets cats p.2))
      | _ => fail
    else pure []
  let present ← readGroups x (fs.map (·.1))
  let other ← match x.get? "other_keys" with
    | none => pure none
    | some spec => some <$> readField o sets cats spec
  let shapes ← if way == .oneOf then
      match x.get? "one_of" with
      | some (.arr ss) => if ss.isEmpty then fail else ss.mapM (fun s => readField o sets cats s)
      | _ => fail
    else pure []
  pure (.mk way rules fs other shapes required exact els list minItems maxItems unique checks present)

def toolKeys : List String :=
  ["fields", "requires", "present_one_of", "ask", "closed", "about", "bind", "conditions", "opened_by", "reply",
   "result", "result_conditions", "result_reply", "moves", "opening_expires_minutes", "watch", "undo",
   "last_good", "handoff", "effect"]

def tableKeys : List String :=
  ["gate", "version", "case", "sets", "tools", "table", "source", "about", "every_value", "results", "plans",
   "openings_expire_minutes", "watch", "undo_within_minutes", "approvals"]

def textKey (o : Oracle) (x : JVal) (k : String) : P (Option String) :=
  match x.get? k with
  | none => pure none
  | some v => if isNonBlank o v then (match v with | .str s => pure (some s) | _ => fail) else fail

/-- `x.get(k) or []` iterated: falsy is empty, a list is read, anything else is a problem. -/
def listOrEmpty (x : JVal) (k : String) : P (List JVal) :=
  match x.get? k with
  | none => pure []
  | some v => if !v.truthy then pure [] else match v with | .arr xs => pure xs | _ => fail

def readReq (o : Oracle) (sets : List (String × List String)) (cats : List String) (fieldNames : List String) (r : JVal) : P Req := do
  let .obj kvs := r | fail
  need (kvs.all (fun p => p.1 ∈ ["record", "key", "field", "rules", "case", "about", "else"]))
  let some (.str record) := r.get? "record" | fail
  let some (.str key) := r.get? "key" | fail
  need (!o.blank record && !o.blank key)
  need (r.has "field" == r.has "rules")
  need (key ∈ fieldNames)
  let els ← readElse o r
  let exact ← readCase r                                -- validated (4.21.0)
  let check ← match r.get? "field" with
    | none => pure none
    | some (.str f) => do
      need (!o.blank f)
      let ls ← readLines o sets cats ((r.get? "rules").getD .null)
      pure (some (f, ls))
    | some _ => fail
  pure { record, key, check, exact, els }

def readCond (o : Oracle) (c : JVal) : P Cond := do
  let .obj kvs := c | fail
  need (kvs.all (fun p => p.1 ∈ ["expr", "else", "ask", "about"]))
  let some (.str e) := c.get? "expr" | fail
  let some (.str els) := c.get? "else" | fail
  need (!o.blank els)
  let ask ← match c.get? "ask" with
    | none => pure false
    | some (.bool b) => pure b
    | some _ => fail
  need (o.celOk e)
  pure { expr := e, els, ask }

/-- `_undo_problems`: the way back of a tool, validated; no decision reads it. -/
def undoOk (o : Oracle) (toolNames fieldNames : List String) (u : JVal) : Bool :=
  match u with
  | .obj [("none", v)] => isNonBlank o v
  | .obj kvs =>
    (match u.get? "within_minutes" with | none => true | some (.int i) => i ≥ 1 | some _ => false)
    && (match u.get? "second_person" with | none => true | some (.bool _) => true | some _ => false)
    && kvs.all (fun p => p.1 ∈ ["tool", "args", "about", "within_minutes", "second_person"])
    && (match u.get? "tool" with | some (.str n) => n ∈ toolNames | _ => false)
    && (match u.get? "args" with
        | none => true
        | some (.obj as) => as.all (fun a => match a.2 with
            | .obj [("from", .str f)] => ((f.splitOn ".").headD "") ∈ fieldNames
            | .obj [("value", _)] => true
            | _ => false)
        | some _ => false)
    && (match u.get? "about" with | none => true | some v => isNonBlank o v)
  | _ => false

def readTool (o : Oracle) (sets : List (String × List String)) (cats : List String) (toolNames : List String)
    (x : JVal) : P Tool := do
  let .obj kvs := x | fail
  let fieldsJ := (x.get? "fields").getD (.obj [])
  let .obj fkvs := fieldsJ | fail
  need (kvs.all (fun p => p.1 ∈ toolKeys))
  match x.get? "effect" with
  | none => pure ()
  | some v => need (match v with | .str "read" | .str "write" | .str "send" => true | _ => false)
  match x.get? "watch" with
  | none => pure ()
  | some w => need (watchNames cats w)
  let ask ← textKey o x "ask"
  let closed ← textKey o x "closed"
  let _reply ← textKey o x "reply"
  let handoff ← textKey o x "handoff"
  let openedBy ← match x.get? "opened_by" with
    | none => pure none
    | some v => match strList v with
      | some rs => if !rs.isEmpty && rs.all (!·.isEmpty) then pure (some rs) else fail
      | none => fail
  let fieldNames := fkvs.map (·.1)
  match x.get? "undo" with
  | none => pure ()
  | some u => need (undoOk o toolNames fieldNames u)
  let present ← readGroups x fieldNames
  let conds ← (← listOrEmpty x "conditions").mapM (readCond o)
  let reqs ← (← listOrEmpty x "requires").mapM (readReq o sets cats fieldNames)
  let fs ← fkvs.mapM (fun p => do pure (p.1, ← readField o sets cats p.2))
  match x.get? "opening_expires_minutes" with
  | none => pure ()
  | some v => need (minutes v)
  pure { fields := fs, present, requires := reqs, conditions := conds, ask, closed, handoff, openedBy }

def readApproval (o : Oracle) (tools : List (String × JVal)) (a : JVal) : P Approval := do
  let .obj kvs := a | fail
  need (kvs.all (fun p => p.1 ∈ ["tool", "fields", "approved_by", "approved_at", "until", "about"]))
  let some (.str tool) := a.get? "tool" | fail
  let some tdef := (tools.find? (·.1 == tool)).map (·.2) | fail
  let .obj _ := tdef | fail
  need (!tdef.has "handoff")
  let some (.obj fields) := a.get? "fields" | fail
  need (!fields.isEmpty)
  let tfields := match tdef.get? "fields" with
    | some v => if v.truthy then v.keys else []
    | none => []
  need (fields.all (fun p => p.1 ∈ tfields))
  need (isNonBlank o ((a.get? "approved_by").getD .null))
  let some (.str at_) := a.get? "approved_at" | fail
  need (!o.blank at_ && (o.iso at_).isSome)
  let untilT ← match a.get? "until" with
    | none => pure none
    | some (.str u) => match o.iso u with | some t => pure (some t) | none => fail
    | some _ => fail
  match a.get? "about" with
  | none | some (.str _) => pure ()
  | some _ => fail
  pure { tool, fields, untilT }

/-- Keys outside the modelled subset: found in the table's own structure, never in a
field's name or a value. -/
partial def outOfScope (t : JVal) : Option String :=
  (["plans"].find? t.has) <|>
  (match t.get? "tools" with
   | some (.obj tools) => tools.findSome? (fun p => toolOut p.2)
   | _ => none)
where
  toolOut (tool : JVal) : Option String :=
    (["bind", "last_good", "result", "result_conditions", "result_reply", "moves"].find? tool.has)
    <|> fieldsOut ((tool.get? "fields").getD .null)
  fieldsOut : JVal → Option String
    | .obj fs => fs.findSome? (fun p => specOut p.2)
    | _ => none
  specOut (f : JVal) : Option String :=
    (["message", "sepa"].find? f.has)
    <|> fieldsOut ((f.get? "fields").getD .null)
    <|> (match f.get? "other_keys" with | some o => specOut o | none => none)
    <|> (match f.get? "one_of" with | some (.arr ss) => ss.findSome? specOut | _ => none)

/-- `problems(table) == []`, for the modelled subset. -/
def readTable (o : Oracle) (t : JVal) : Parsed :=
  match t with
  | .obj _ =>
    match t.get? "gate" with
    | some g =>
      if (match g.num? with | some n => numEq n (4, 0) | none => false) then
        match outOfScope t with
        | some k => .outOfScope k
        | none => match body t with
          | .ok tab => .ok tab
          | .error _ => .invalid
      else .notATable
    | none => .notATable
  | _ => .notATable
where
  body (t : JVal) : P Table := do
    match t with
    | .obj kvs => need (kvs.all (fun p => p.1 ∈ tableKeys))
    | _ => fail
    match t.get? "version" with
    | none => pure ()
    | some v => need (match v with | .int _ => true | _ => false)
    for k in ["openings_expire_minutes", "undo_within_minutes"] do
      match t.get? k with
      | none => pure ()
      | some v => need (minutes v)
    let cats ← match t.get? "watch" with
      | none => pure []
      | some (.obj ws) =>
        if !ws.isEmpty && ws.all (fun p => watchName p.1 && isNonBlank o p.2) then pure (ws.map (·.1)) else fail
      | some _ => fail
    let exact ← match t.get? "case" with
      | none => pure false
      | some c => match caseOf c with | some e => pure e | none => fail
    let sets ← match t.get? "sets" with
      | none => pure []
      | some v =>
        if !v.truthy then pure []
        else match v with
          | .obj skvs => skvs.mapM (fun p => match strList p.2 with | some xs => pure (p.1, xs) | none => fail)
          | _ => fail
    let everyJ ← listOrEmpty t "every_value"
    let every ← everyJ.mapM (readLine o sets cats)
    need (every.all (fun l => l.word != .allow))
    match t.get? "results" with
    | none | some (.str "open") | some (.str "closed") => pure ()
    | some _ => fail
    let some (.obj tools) := t.get? "tools" | fail
    need (!tools.isEmpty)
    let ts ← tools.mapM (fun p => do pure (p.1, ← readTool o sets cats (tools.map (·.1)) p.2))
    let approvals ← match t.get? "approvals" with
      | none => pure []
      | some (.arr xs) => xs.mapM (readApproval o tools)
      | some _ => fail
    pure { exact, sets, every, tools := ts, approvals }

end parse

end Gate
